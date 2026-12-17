import 'dotenv/config';
import express, { type NextFunction, type Request, type Response } from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { createServer as createViteServer } from 'vite';
import { getBootstrapStatus, runInitialAdminBootstrap } from './server/adminBootstrap.ts';
import {
  createRateLimiter,
  optionalAuth,
  requireAuth,
  requireMinRole,
  writeAdminAuditLog,
} from './server/authMiddleware.ts';
import {
  HAS_ADMIN_SDK_IAM,
  INITIAL_ADMIN_USERNAME,
  firebaseConfig,
  isSafeDocId,
  isSafeUsername,
} from './server/config.ts';
import {
  commitWriteDoc,
  deleteFirestoreDoc,
  getFirestoreDoc,
  runStructuredQuery,
} from './server/firestoreRest.ts';
import {
  adminUserUpdateSchema,
  createAnnouncementSchema,
  createOrderSchema,
  createProductSchema,
  createReviewSchema,
  createSupportTicketSchema,
  resolveUsernameSchema,
  siteSettingsSchema,
  updateProductSchema,
  updateProfileSchema,
  updateSupportTicketSchema,
} from './server/validators.ts';


function sendError(res: Response, err: unknown, fallback = 'Internal server error.') {
  const typed = err as Error & { status?: number };
  const status = typed?.status && typed.status >= 400 && typed.status < 600 ? typed.status : 500;
  const message =
    status === 403
      ? 'Permission denied by database security rules.'
      : status === 404
        ? 'Requested record was not found.'
        : status >= 500
          ? fallback
          : typed.message || fallback;
  res.status(status).json({ error: message });
}

async function startServer() {
  const app = express();
  app.set('trust proxy', 1);
  app.use(express.json({ limit: '1mb' }));

  const apiLimiter = createRateLimiter(120, 60_000);
  const writeLimiter = createRateLimiter(40, 60_000);
  app.use('/api', apiLimiter);

  // Public health check (no secrets or metadata exposed)
  app.get('/api/health', (_req, res) => {
    res.json({
      ok: true,
      projectId: firebaseConfig.projectId,
      databaseId: firebaseConfig.firestoreDatabaseId,
      authMode: 'firebase-id-token-bearer',
      iamAdminSdkEnabled: HAS_ADMIN_SDK_IAM,
    });
  });

  // Public site settings (returns null exchange rate if admin has not configured one)
  app.get('/api/site-settings', async (_req, res) => {
    try {
      const settings = await getFirestoreDoc<{
        siteName?: string;
        tagline?: string;
        maintenanceMode?: boolean;
        featuredBannerEnabled?: boolean;
        usdToTomanRate?: number;
        exchangeRateUpdatedAt?: string;
      }>('siteSettings/global');
      res.json({
        siteName: settings?.siteName || 'NovaStore',
        tagline: settings?.tagline || '',
        maintenanceMode: Boolean(settings?.maintenanceMode),
        featuredBannerEnabled: settings?.featuredBannerEnabled !== false,
        usdToTomanRate:
          typeof settings?.usdToTomanRate === 'number' && settings.usdToTomanRate > 0
            ? settings.usdToTomanRate
            : null,
        exchangeRateUpdatedAt: settings?.exchangeRateUpdatedAt || null,
      });
    } catch {
      res.json({
        siteName: 'NovaStore',
        tagline: '',
        maintenanceMode: false,
        featuredBannerEnabled: true,
        usdToTomanRate: null,
        exchangeRateUpdatedAt: null,
      });
    }
  });

  // Rate-limited username -> email lookup for login (requires IAM Admin SDK so emails are never publicly exposed)
  const usernameLookupLimiter = createRateLimiter(10, 60_000);
  app.post('/api/auth/resolve-username', usernameLookupLimiter, async (req, res) => {
    const parsed = resolveUsernameSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid username format.' });
      return;
    }
    const usernameLower = parsed.data.username.toLowerCase();
    if (!isSafeUsername(usernameLower)) {
      res.status(400).json({ error: 'Invalid username.' });
      return;
    }
    if (!HAS_ADMIN_SDK_IAM) {
      res.status(503).json({
        code: 'USERNAME_LOOKUP_REQUIRES_ADMIN_SDK',
        error:
          'Username login requires Firebase Admin SDK credentials on the server to protect user emails from public exposure. Please sign in with your email address.',
      });
      return;
    }
    res.status(404).json({ error: 'No account found for that username.' });
  });

  // --- /api/auth/* ---
  app.get('/api/auth/me', requireAuth, async (req, res) => {
    try {
      const auth = req.auth!;
      const [profile, privateInfo] = await Promise.all([
        getFirestoreDoc(`users/${auth.uid}`, auth.idToken),
        getFirestoreDoc(`users/${auth.uid}/private/info`, auth.idToken),
      ]);
      res.json({
        uid: auth.uid,
        email: auth.email,
        emailVerified: auth.emailVerified,
        role: auth.role,
        profile,
        privateInfo,
      });
    } catch (err) {
      sendError(res, err, 'Failed to fetch account profile.');
    }
  });

  // --- /api/products/* ---
  app.get('/api/products', optionalAuth, async (req, res) => {
    try {
      const includeDrafts = req.query.includeDrafts === 'true';
      const isStaff =
        req.auth?.emailVerified &&
        ['moderator', 'admin', 'super_admin'].includes(req.auth.role);

      const query: Record<string, unknown> = {
        from: [{ collectionId: 'products' }],
        limit: 100,
      };
      if (!(includeDrafts && isStaff)) {
        query.where = {
          fieldFilter: {
            field: { fieldPath: 'status' },
            op: 'EQUAL',
            value: { stringValue: 'published' },
          },
        };
      }
      const items = await runStructuredQuery(query, req.auth?.idToken);
      res.json({ products: items });
    } catch (err) {
      sendError(res, err, 'Failed to load products.');
    }
  });

  app.get('/api/products/:id', optionalAuth, async (req, res) => {
    try {
      const id = String(req.params.id ?? '');
      if (!isSafeDocId(id)) {
        res.status(400).json({ error: 'Invalid product identifier.' });
        return;
      }
      const item = await getFirestoreDoc(`products/${id}`, req.auth?.idToken);
      if (!item) {
        res.status(404).json({ error: 'Product not found.' });
        return;
      }
      res.json({ product: item });
    } catch (err) {
      sendError(res, err, 'Failed to load product.');
    }
  });

  // --- /api/categories/* ---
  app.get('/api/categories', optionalAuth, async (_req, res) => {
    try {
      const items = await runStructuredQuery({
        from: [{ collectionId: 'categories' }],
        where: {
          fieldFilter: {
            field: { fieldPath: 'active' },
            op: 'EQUAL',
            value: { booleanValue: true },
          },
        },
        limit: 50,
      });
      res.json({ categories: items });
    } catch (err) {
      sendError(res, err, 'Failed to load categories.');
    }
  });

  // --- /api/announcements ---
  app.get('/api/announcements', optionalAuth, async (req, res) => {
    try {
      const items = await runStructuredQuery(
        {
          from: [{ collectionId: 'announcements' }],
          where: {
            fieldFilter: {
              field: { fieldPath: 'active' },
              op: 'EQUAL',
              value: { booleanValue: true },
            },
          },
          limit: 20,
        },
        req.auth?.idToken
      );
      res.json({ announcements: items });
    } catch (err) {
      sendError(res, err, 'Failed to load announcements.');
    }
  });

  // --- /api/users/* ---
  app.get('/api/users/me', requireAuth, async (req, res) => {
    try {
      const auth = req.auth!;
      const [profile, privateInfo] = await Promise.all([
        getFirestoreDoc(`users/${auth.uid}`, auth.idToken),
        getFirestoreDoc(`users/${auth.uid}/private/info`, auth.idToken),
      ]);
      res.json({ profile, privateInfo, role: auth.role });
    } catch (err) {
      sendError(res, err, 'Failed to load user profile.');
    }
  });

  app.patch('/api/users/me', requireAuth, writeLimiter, async (req, res) => {
    const parsed = updateProfileSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid profile update.' });
      return;
    }
    try {
      const auth = req.auth!;
      const data = parsed.data;
      const publicFields: Record<string, unknown> = {};
      if (data.displayName !== undefined) publicFields.displayName = data.displayName;
      if (data.bio !== undefined) publicFields.bio = data.bio;
      if (data.photoURL !== undefined) publicFields.photoURL = data.photoURL;
      if (data.username !== undefined) {
        publicFields.username = data.username;
        publicFields.usernameLower = data.username.toLowerCase();
      }
      if (data.mustChangePassword === false) {
        publicFields.mustChangePassword = false;
      }
      if (Object.keys(publicFields).length > 0) {
        const existingProfile = await getFirestoreDoc<Record<string, unknown>>(
          `users/${auth.uid}`,
          auth.idToken
        );
        if (existingProfile) {
          await commitWriteDoc(
            `users/${auth.uid}`,
            { ...publicFields },
            {
              idToken: auth.idToken,
              updateMaskFields: Object.keys(publicFields),
              serverTimestampFields: ['updatedAt'],
            }
          );
        }
      }

      const privateKeys: Array<keyof typeof data> = [
        'theme',
        'accentHex',
        'galaxyEffects',
        'animationsEnabled',
        'currency',
        'language',
        'emailNotifications',
        'updateAlerts',
        'themeConfig',
        'bgSettings',
      ];
      const privateFields: Record<string, unknown> = {};
      for (const key of privateKeys) {
        if (data[key] !== undefined) privateFields[key] = data[key];
      }
      if (Object.keys(privateFields).length > 0) {
        await commitWriteDoc(
          `users/${auth.uid}/private/info`,
          {
            uid: auth.uid,
            email: auth.email,
            emailVerified: auth.emailVerified,
            ...privateFields,
          },
          {
            idToken: auth.idToken,
            updateMaskFields: ['uid', 'email', 'emailVerified', ...Object.keys(privateFields)],
            serverTimestampFields: ['updatedAt'],
          }
        );
      }
      res.json({ ok: true });
    } catch (err) {
      sendError(res, err, 'Failed to update profile.');
    }
  });

  app.get('/api/users/me/activity', requireAuth, async (req, res) => {
    try {
      const auth = req.auth!;
      const activity = await runStructuredQuery(
        { from: [{ collectionId: 'activity' }], limit: 30 },
        auth.idToken,
        `users/${auth.uid}`
      );
      res.json({ activity });
    } catch {
      res.json({ activity: [] });
    }
  });

  app.post('/api/users/me/activity', requireAuth, writeLimiter, async (req, res) => {
    const auth = req.auth!;
    const action = typeof req.body?.action === 'string' ? req.body.action.trim().slice(0, 80) : '';
    const detail = typeof req.body?.detail === 'string' ? req.body.detail.trim().slice(0, 240) : '';
    if (action.length < 2) {
      res.status(400).json({ error: 'Invalid activity action.' });
      return;
    }
    try {
      const eventId = `act_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;
      await commitWriteDoc(
        `users/${auth.uid}/activity/${eventId}`,
        {
          uid: auth.uid,
          action,
          ...(detail ? { detail } : {}),
        },
        {
          idToken: auth.idToken,
          serverTimestampFields: ['createdAt'],
        }
      );
      res.status(201).json({ id: eventId });
    } catch (err) {
      sendError(res, err, 'Failed to record activity.');
    }
  });

  // --- /api/reviews/* ---
  app.get('/api/reviews', async (req, res) => {
    try {
      const productId = typeof req.query.productId === 'string' ? req.query.productId : '';
      const query: Record<string, unknown> = {
        from: [{ collectionId: 'reviews' }],
        limit: 50,
      };
      if (productId) {
        if (!isSafeDocId(productId)) {
          res.status(400).json({ error: 'Invalid productId filter.' });
          return;
        }
        query.where = {
          fieldFilter: {
            field: { fieldPath: 'productId' },
            op: 'EQUAL',
            value: { stringValue: productId },
          },
        };
      }
      const reviews = await runStructuredQuery(query);
      res.json({ reviews });
    } catch (err) {
      sendError(res, err, 'Failed to load reviews.');
    }
  });

  app.post('/api/reviews', requireAuth, writeLimiter, async (req, res) => {
    const auth = req.auth!;
    if (!auth.emailVerified) {
      res.status(403).json({ error: 'Verify your email address before posting a review.' });
      return;
    }
    const parsed = createReviewSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid review payload.' });
      return;
    }
    try {
      const reviewId = `rev_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
      await commitWriteDoc(
        `reviews/${reviewId}`,
        {
          productId: parsed.data.productId,
          authorId: auth.uid,
          authorName: parsed.data.authorName,
          roleLabel: parsed.data.roleLabel || 'Customer',
          rating: parsed.data.rating,
          comment: parsed.data.comment,
          verifiedPurchase: false,
        },
        {
          idToken: auth.idToken,
          serverTimestampFields: ['createdAt', 'updatedAt'],
        }
      );
      res.status(201).json({ id: reviewId });
    } catch (err) {
      sendError(res, err, 'Failed to create review.');
    }
  });

  // --- /api/orders/* ---
  app.get('/api/orders/mine', requireAuth, async (req, res) => {
    try {
      const auth = req.auth!;
      const orders = await runStructuredQuery(
        {
          from: [{ collectionId: 'orders' }],
          where: {
            fieldFilter: {
              field: { fieldPath: 'customerId' },
              op: 'EQUAL',
              value: { stringValue: auth.uid },
            },
          },
          limit: 50,
        },
        auth.idToken
      );
      res.json({ orders });
    } catch (err) {
      sendError(res, err, 'Failed to fetch orders.');
    }
  });

  app.post('/api/orders', requireAuth, writeLimiter, async (req, res) => {
    const auth = req.auth!;
    if (!auth.emailVerified) {
      res.status(403).json({ error: 'Verify your email address before creating an order.' });
      return;
    }
    const parsed = createOrderSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid order request.' });
      return;
    }
    try {
      // Compute authoritative subtotal strictly from Firestore product documents
      let totalAmount = 0;
      for (const productId of parsed.data.productIds) {
        const prod = await getFirestoreDoc<{ price?: number; discountPrice?: number; status?: string }>(
          `products/${productId}`,
          auth.idToken
        );
        if (!prod || prod.status !== 'published') {
          res.status(400).json({ error: `Product ${productId} is unavailable.` });
          return;
        }
        const effective =
          typeof prod.discountPrice === 'number' && prod.discountPrice < (prod.price ?? 0)
            ? prod.discountPrice
            : (prod.price ?? 0);
        totalAmount += effective;
      }
      totalAmount = Number(totalAmount.toFixed(2));
      const orderId = `ord_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
      await commitWriteDoc(
        `orders/${orderId}`,
        {
          customerId: auth.uid,
          productIds: parsed.data.productIds,
          totalAmount,
          currency: parsed.data.currency,
          paymentProvider: 'pending_setup',
          paymentStatus: 'pending',
          orderStatus: 'pending',
          ...(parsed.data.couponCode ? { couponCode: parsed.data.couponCode.toUpperCase() } : {}),
        },
        {
          idToken: auth.idToken,
          serverTimestampFields: ['createdAt', 'updatedAt'],
        }
      );
      res.status(201).json({
        id: orderId,
        paymentStatus: 'pending',
        orderStatus: 'pending',
        totalAmount,
        note: 'Stripe payment verification connects in Stage 4.',
      });
    } catch (err) {
      sendError(res, err, 'Failed to create pending order.');
    }
  });

  // --- /api/support/* ---
  app.get('/api/support/mine', requireAuth, async (req, res) => {
    try {
      const auth = req.auth!;
      const tickets = await runStructuredQuery(
        {
          from: [{ collectionId: 'supportTickets' }],
          where: {
            fieldFilter: {
              field: { fieldPath: 'userId' },
              op: 'EQUAL',
              value: { stringValue: auth.uid },
            },
          },
          limit: 50,
        },
        auth.idToken
      );
      res.json({ tickets });
    } catch (err) {
      sendError(res, err, 'Failed to load support tickets.');
    }
  });

  app.post('/api/support', requireAuth, writeLimiter, async (req, res) => {
    const parsed = createSupportTicketSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid support ticket.' });
      return;
    }
    try {
      const auth = req.auth!;
      const ticketId = `tkt_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
      await commitWriteDoc(
        `supportTickets/${ticketId}`,
        {
          userId: auth.uid,
          subject: parsed.data.subject,
          message: parsed.data.message,
          status: 'open',
        },
        {
          idToken: auth.idToken,
          serverTimestampFields: ['createdAt', 'updatedAt'],
        }
      );
      res.status(201).json({ id: ticketId });
    } catch (err) {
      sendError(res, err, 'Failed to submit support ticket.');
    }
  });

  // --- Protected /api/admin/* ---
  const adminRouter = express.Router();
  adminRouter.use(requireAuth, requireMinRole('admin'));

  adminRouter.get('/products', async (req, res) => {
    try {
      const products = await runStructuredQuery(
        { from: [{ collectionId: 'products' }], limit: 200 },
        req.auth!.idToken
      );
      res.json({ products });
    } catch (err) {
      sendError(res, err, 'Failed to load inventory.');
    }
  });

  adminRouter.post('/products', writeLimiter, async (req, res) => {
    const parsed = createProductSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid product payload.' });
      return;
    }
    try {
      const auth = req.auth!;
      const productId = `prod_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;
      const payload: Record<string, unknown> = {
        id: productId,
        ...parsed.data,
        productType: parsed.data.category,
        minecraftVersions: parsed.data.minecraftVersions ?? ['1.21.4'],
        loaders: parsed.data.loaders ?? ['Paper'],
        tags: parsed.data.tags ?? [parsed.data.category],
        requirements: parsed.data.requirements ?? ['Java 21+'],
        installSteps: parsed.data.installSteps ?? ['Upload file to your server or launcher folder.'],
        visualPreset: parsed.data.visualPreset ?? 'eclipse-wave',
        fileFormat: parsed.data.fileFormat ?? (parsed.data.category === 'plugins' || parsed.data.category === 'mods' ? '.JAR' : '.ZIP'),
        fileSize: parsed.data.fileSize ?? 'Pending upload',
        rating: 0,
        reviewCount: 0,
        downloads: 0,
        featured: parsed.data.featured ?? false,
        trending: parsed.data.trending ?? false,
        isNewRelease: parsed.data.isNewRelease ?? true,
        isDemoContent: false,
        ownerId: auth.uid,
      };
      await commitWriteDoc(`products/${productId}`, payload, {
        idToken: auth.idToken,
        serverTimestampFields: ['createdAt', 'updatedAt'],
      });
      await writeAdminAuditLog(auth, 'product.create', 'product', productId, `Created product "${parsed.data.name}"`);
      res.status(201).json({ id: productId, product: payload });
    } catch (err) {
      sendError(res, err, 'Failed to create product.');
    }
  });

  adminRouter.patch('/products/:id', writeLimiter, async (req, res) => {
    const id = String(req.params.id ?? '');
    if (!isSafeDocId(id)) {
      res.status(400).json({ error: 'Invalid product ID.' });
      return;
    }
    const parsed = updateProductSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid product update.' });
      return;
    }
    try {
      const auth = req.auth!;
      const existing = await getFirestoreDoc<Record<string, unknown>>(`products/${id}`, auth.idToken);
      if (!existing) {
        res.status(404).json({ error: 'Product not found.' });
        return;
      }
      const updates: Record<string, unknown> = { ...parsed.data };
      const updateMaskFields = Object.keys(updates);
      if (updateMaskFields.length === 0) {
        res.status(400).json({ error: 'No fields provided for update.' });
        return;
      }
      await commitWriteDoc(`products/${id}`, updates, {
        idToken: auth.idToken,
        updateMaskFields,
        serverTimestampFields: ['updatedAt'],
      });
      await writeAdminAuditLog(auth, 'product.update', 'product', id, `Updated fields: ${updateMaskFields.join(', ')}`);
      res.json({ ok: true, id });
    } catch (err) {
      sendError(res, err, 'Failed to update product.');
    }
  });

  adminRouter.delete('/products/:id', writeLimiter, async (req, res) => {
    const id = String(req.params.id ?? '');
    if (!isSafeDocId(id)) {
      res.status(400).json({ error: 'Invalid product ID.' });
      return;
    }
    try {
      const auth = req.auth!;
      await deleteFirestoreDoc(`products/${id}`, auth.idToken);
      await writeAdminAuditLog(auth, 'product.delete', 'product', id, `Deleted product ${id}`);
      res.json({ ok: true });
    } catch (err) {
      sendError(res, err, 'Failed to delete product.');
    }
  });

  adminRouter.get('/users', async (req, res) => {
    try {
      const users = await runStructuredQuery(
        { from: [{ collectionId: 'users' }], limit: 200 },
        req.auth!.idToken
      );
      res.json({ users });
    } catch (err) {
      sendError(res, err, 'Failed to load users.');
    }
  });

  adminRouter.get('/users/:uid/details', async (req, res) => {
    const uid = String(req.params.uid ?? '');
    if (!isSafeDocId(uid)) {
      res.status(400).json({ error: 'Invalid user ID.' });
      return;
    }
    try {
      const auth = req.auth!;
      const [profile, privateInfo, orders, activity] = await Promise.all([
        getFirestoreDoc(`users/${uid}`, auth.idToken),
        getFirestoreDoc(`users/${uid}/private/info`, auth.idToken).catch(() => null),
        runStructuredQuery(
          {
            from: [{ collectionId: 'orders' }],
            where: {
              fieldFilter: {
                field: { fieldPath: 'customerId' },
                op: 'EQUAL',
                value: { stringValue: uid },
              },
            },
            limit: 50,
          },
          auth.idToken
        ).catch(() => []),
        runStructuredQuery(
          { from: [{ collectionId: 'activity' }], limit: 30 },
          auth.idToken,
          `users/${uid}`
        ).catch(() => []),
      ]);
      res.json({ profile, privateInfo, orders, activity });
    } catch (err) {
      sendError(res, err, 'Failed to load user details.');
    }
  });

  adminRouter.patch('/users/:uid', writeLimiter, async (req, res) => {
    const uid = String(req.params.uid ?? '');
    if (!isSafeDocId(uid)) {
      res.status(400).json({ error: 'Invalid user ID.' });
      return;
    }
    const parsed = adminUserUpdateSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid user update.' });
      return;
    }
    try {
      const auth = req.auth!;
      const target = await getFirestoreDoc<{ role?: string; email?: string }>(`users/${uid}`, auth.idToken);
      if (!target) {
        res.status(404).json({ error: 'User not found.' });
        return;
      }

      if (parsed.data.role !== undefined) {
        if (auth.role !== 'super_admin') {
          res.status(403).json({ error: 'Only Super Administrators can change user roles.' });
          return;
        }
        await commitWriteDoc(
          `users/${uid}`,
          { role: parsed.data.role },
          {
            idToken: auth.idToken,
            updateMaskFields: ['role'],
            serverTimestampFields: ['updatedAt'],
          }
        );
        if (parsed.data.role === 'customer') {
          await deleteFirestoreDoc(`admins/${uid}`, auth.idToken).catch(() => undefined);
        } else {
          const grantEmail = parsed.data.email || (await getFirestoreDoc<{ email?: string }>(`users/${uid}/private/info`, auth.idToken))?.email || '';
          if (grantEmail) {
            await commitWriteDoc(
              `admins/${uid}`,
              {
                uid,
                email: grantEmail,
                role: parsed.data.role,
                assignedBy: auth.uid,
              },
              {
                idToken: auth.idToken,
                serverTimestampFields: ['assignedAt'],
              }
            );
          }
        }
        await writeAdminAuditLog(auth, 'user.role_change', 'user', uid, `Changed role to ${parsed.data.role}`);
      }

      if (parsed.data.status !== undefined) {
        await commitWriteDoc(
          `users/${uid}`,
          { status: parsed.data.status },
          {
            idToken: auth.idToken,
            updateMaskFields: ['status'],
            serverTimestampFields: ['updatedAt'],
          }
        );
        await writeAdminAuditLog(auth, 'user.status_change', 'user', uid, `Set status to ${parsed.data.status}`);
      }

      res.json({ ok: true });
    } catch (err) {
      sendError(res, err, 'Failed to update user account.');
    }
  });

  adminRouter.get('/site-settings', async (req, res) => {
    try {
      const settings = await getFirestoreDoc('siteSettings/global', req.auth!.idToken);
      res.json({ settings });
    } catch (err) {
      sendError(res, err, 'Failed to load site settings.');
    }
  });

  adminRouter.put('/site-settings', writeLimiter, async (req, res) => {
    const parsed = siteSettingsSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid site settings.' });
      return;
    }
    try {
      const auth = req.auth!;
      const payload: Record<string, unknown> = {
        siteName: parsed.data.siteName,
        tagline: parsed.data.tagline ?? '',
        maintenanceMode: parsed.data.maintenanceMode,
        featuredBannerEnabled: parsed.data.featuredBannerEnabled,
        adminUsername: parsed.data.adminUsername || INITIAL_ADMIN_USERNAME,
        updatedBy: auth.uid,
      };
      const serverTsFields = ['updatedAt'];
      if (typeof parsed.data.usdToTomanRate === 'number' && parsed.data.usdToTomanRate > 0) {
        payload.usdToTomanRate = parsed.data.usdToTomanRate;
        serverTsFields.push('exchangeRateUpdatedAt');
      }
      await commitWriteDoc('siteSettings/global', payload, {
        idToken: auth.idToken,
        serverTimestampFields: serverTsFields,
      });
      await writeAdminAuditLog(
        auth,
        'settings.update',
        'siteSettings',
        'global',
        `Updated site settings${payload.usdToTomanRate ? ` (USD->IRT: ${payload.usdToTomanRate})` : ''}`
      );
      res.json({ ok: true });
    } catch (err) {
      sendError(res, err, 'Failed to save site settings.');
    }
  });

  adminRouter.get('/bootstrap-status', (_req, res) => {
    res.json(getBootstrapStatus());
  });

  adminRouter.post('/bootstrap', writeLimiter, requireMinRole('super_admin'), async (req, res) => {
    try {
      const result = await runInitialAdminBootstrap();
      if (!result.ok) {
        res.status(400).json(result);
        return;
      }
      // The first bootstrap changes custom claims; the request's existing ID token may not
      // contain the new claim yet, so audit logging must wait until the next authenticated action.
      res.json(result);
    } catch (err) {
      sendError(res, err, 'Bootstrap execution failed.');
    }
  });

  adminRouter.get('/orders', async (req, res) => {
    try {
      const orders = await runStructuredQuery(
        { from: [{ collectionId: 'orders' }], limit: 100 },
        req.auth!.idToken
      );
      res.json({ orders });
    } catch (err) {
      sendError(res, err, 'Failed to load orders.');
    }
  });

  adminRouter.get('/reviews', async (req, res) => {
    try {
      const reviews = await runStructuredQuery(
        { from: [{ collectionId: 'reviews' }], limit: 100 },
        req.auth!.idToken
      );
      res.json({ reviews });
    } catch (err) {
      sendError(res, err, 'Failed to load reviews.');
    }
  });

  adminRouter.delete('/reviews/:id', writeLimiter, async (req, res) => {
    const id = String(req.params.id ?? '');
    if (!isSafeDocId(id)) {
      res.status(400).json({ error: 'Invalid review ID.' });
      return;
    }
    try {
      const auth = req.auth!;
      await deleteFirestoreDoc(`reviews/${id}`, auth.idToken);
      await writeAdminAuditLog(auth, 'review.delete', 'review', id, `Removed review ${id}`);
      res.json({ ok: true });
    } catch (err) {
      sendError(res, err, 'Failed to delete review.');
    }
  });

  adminRouter.get('/tickets', async (req, res) => {
    try {
      const tickets = await runStructuredQuery(
        { from: [{ collectionId: 'supportTickets' }], limit: 100 },
        req.auth!.idToken
      );
      res.json({ tickets });
    } catch (err) {
      sendError(res, err, 'Failed to load support tickets.');
    }
  });

  adminRouter.patch('/tickets/:id', writeLimiter, async (req, res) => {
    const id = String(req.params.id ?? '');
    if (!isSafeDocId(id)) {
      res.status(400).json({ error: 'Invalid ticket ID.' });
      return;
    }
    const parsed = updateSupportTicketSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid ticket update.' });
      return;
    }
    try {
      const auth = req.auth!;
      const updates: Record<string, unknown> = { status: parsed.data.status };
      if (parsed.data.adminReply !== undefined) updates.adminReply = parsed.data.adminReply;
      await commitWriteDoc(`supportTickets/${id}`, updates, {
        idToken: auth.idToken,
        updateMaskFields: Object.keys(updates),
        serverTimestampFields: ['updatedAt'],
      });
      await writeAdminAuditLog(auth, 'ticket.update', 'supportTicket', id, `Status set to ${parsed.data.status}`);
      res.json({ ok: true });
    } catch (err) {
      sendError(res, err, 'Failed to update ticket.');
    }
  });

  adminRouter.get('/announcements', async (req, res) => {
    try {
      const announcements = await runStructuredQuery(
        { from: [{ collectionId: 'announcements' }], limit: 50 },
        req.auth!.idToken
      );
      res.json({ announcements });
    } catch (err) {
      sendError(res, err, 'Failed to load announcements.');
    }
  });

  adminRouter.post('/announcements', writeLimiter, async (req, res) => {
    const parsed = createAnnouncementSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid announcement.' });
      return;
    }
    try {
      const auth = req.auth!;
      const id = `ann_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;
      await commitWriteDoc(
        `announcements/${id}`,
        { ...parsed.data, authorId: auth.uid },
        {
          idToken: auth.idToken,
          serverTimestampFields: ['createdAt', 'updatedAt'],
        }
      );
      await writeAdminAuditLog(auth, 'announcement.create', 'announcement', id, `Posted "${parsed.data.title}"`);
      res.status(201).json({ id });
    } catch (err) {
      sendError(res, err, 'Failed to create announcement.');
    }
  });

  adminRouter.delete('/announcements/:id', writeLimiter, async (req, res) => {
    const id = String(req.params.id ?? '');
    if (!isSafeDocId(id)) {
      res.status(400).json({ error: 'Invalid announcement ID.' });
      return;
    }
    try {
      const auth = req.auth!;
      await deleteFirestoreDoc(`announcements/${id}`, auth.idToken);
      await writeAdminAuditLog(auth, 'announcement.delete', 'announcement', id, `Deleted announcement ${id}`);
      res.json({ ok: true });
    } catch (err) {
      sendError(res, err, 'Failed to delete announcement.');
    }
  });

  adminRouter.get('/logs', async (req, res) => {
    try {
      const logs = await runStructuredQuery(
        { from: [{ collectionId: 'adminLogs' }], limit: 100 },
        req.auth!.idToken
      );
      res.json({ logs });
    } catch (err) {
      sendError(res, err, 'Failed to load audit logs.');
    }
  });

  app.use('/api/admin', adminRouter);

  // Unknown API route 404
  app.use('/api', (_req, res) => {
    res.status(404).json({ error: 'API endpoint not found.' });
  });

  // Serve Vite dev middleware in dev or dist/ in production
  const isProd = process.env.NODE_ENV === 'production';
  if (!isProd) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      const indexFile = path.join(distDir, 'index.html');
      if (fs.existsSync(indexFile)) {
        res.sendFile(indexFile);
      } else {
        res.status(404).send('Build output not found.');
      }
    });
  }

  // Express error handler
  app.use((err: Error, _req: Request, res: Response, _next: NextFunction) => {
    console.error('[NovaStore API Error]', err.message);
    res.status(500).json({ error: 'Unexpected server error.' });
  });

  const port = Number(process.env.PORT || 3000);
  app.listen(port, '0.0.0.0', () => {
    console.log(`NovaStore full-stack server running on http://localhost:${port}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start NovaStore server:', err);
  process.exit(1);
});
