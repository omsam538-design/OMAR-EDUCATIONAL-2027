import 'dotenv/config';
import express, { type Request, type Response } from 'express';
import fs from 'node:fs/promises';
import path from 'node:path';
import multer from 'multer';
import {
  createExamModel,
  createPasswordResetRequest,
  createPasswordUser,
  deleteExamModelById,
  deleteUserById,
  ensureInitialSeedData,
  getAdminStats,
  getExamModelById,
  getUserAuthRecordByEmailOrUsername,
  getUserById,
  hasAnySuperAdmin,
  incrementModelCounter,
  listAuditLogs,
  listExamModels,
  listPendingPasswordResetRequests,
  listUsersAdmin,
  recordAuditLog,
  setUserActiveStatus,
  updateExamModel,
  updateUserPasswordHash,
  updateUserRoleAndPermissions,
  verifyAndConsumeResetToken,
} from './src/db/queries.ts';
import {
  DEFAULT_ADMIN_PERMISSIONS,
  DEFAULT_STUDENT_PERMISSIONS,
  type AdminPermissions,
} from './src/db/schema.ts';
import {
  generateOneTimeResetCode,
  hashPassword,
  hashResetToken,
  signSessionToken,
  verifyPassword,
} from './src/lib/auth-crypto.ts';
import {
  deletePrivatePdf,
  readPrivatePdf,
  savePrivatePdf,
} from './src/lib/pdf-storage.ts';
import {
  requireAdminPermission,
  requireAuth,
  requireRole,
  type AuthRequest,
} from './src/middleware/auth.ts';

const app = express();
const PORT = Number(process.env['PORT'] || 3000);
const isProd = process.env['NODE_ENV'] === 'production';

app.set('trust proxy', 1);
app.use(express.json({ limit: '1mb' }));

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 25 * 1024 * 1024 },
  fileFilter: (_req, file, cb) => {
    const isPdfMime =
      file.mimetype === 'application/pdf' ||
      file.originalname.toLowerCase().endsWith('.pdf');
    if (!isPdfMime) {
      cb(new Error('يُسمح فقط برفع ملفات بصيغة PDF.'));
      return;
    }
    cb(null, true);
  },
});

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function parsePositiveInt(raw: string | undefined): number | null {
  if (!raw) return null;
  const num = Number(raw);
  if (!Number.isSafeInteger(num) || num <= 0) return null;
  return num;
}

function sanitizePermissions(
  input: unknown,
  fallback: AdminPermissions = DEFAULT_ADMIN_PERMISSIONS,
): AdminPermissions {
  if (!input || typeof input !== 'object') return { ...fallback };
  const obj = input as Record<string, unknown>;
  return {
    canManageModels:
      typeof obj.canManageModels === 'boolean'
        ? obj.canManageModels
        : fallback.canManageModels,
    canUploadPdf:
      typeof obj.canUploadPdf === 'boolean'
        ? obj.canUploadPdf
        : fallback.canUploadPdf,
    canManageStudents:
      typeof obj.canManageStudents === 'boolean'
        ? obj.canManageStudents
        : fallback.canManageStudents,
    canViewAuditLogs:
      typeof obj.canViewAuditLogs === 'boolean'
        ? obj.canViewAuditLogs
        : fallback.canViewAuditLogs,
    canResetPasswords:
      typeof obj.canResetPasswords === 'boolean'
        ? obj.canResetPasswords
        : fallback.canResetPasswords,
  };
}

// Health check
app.get('/api/health', (_req: Request, res: Response) => {
  res.json({ ok: true });
});

// Public catalog metadata (NO PDF files, NO storage keys, NO user PII)
app.get('/api/catalog', async (req: Request, res: Response) => {
  try {
    await ensureInitialSeedData();
    const q = typeof req.query.q === 'string' ? req.query.q : undefined;
    const subject =
      typeof req.query.subject === 'string' ? req.query.subject : undefined;
    const term = typeof req.query.term === 'string' ? req.query.term : undefined;
    const modelType =
      typeof req.query.modelType === 'string' ? req.query.modelType : undefined;

    const models = await listExamModels({
      q,
      subject,
      term,
      modelType,
      includeUnpublished: false,
    });

    res.json({ models });
  } catch (error) {
    console.error('Public catalog error:', error);
    res.status(500).json({ error: 'تعذر تحميل النماذج الاسترشادية حاليًا.' });
  }
});

// Public shared-link metadata so unauthenticated recipients see what was shared and are prompted to sign in
app.get('/api/models/:id/public-meta', async (req: Request, res: Response) => {
  try {
    await ensureInitialSeedData();
    const id = parsePositiveInt(req.params.id);
    if (!id) {
      res.status(400).json({ error: 'معرف النموذج غير صالح.' });
      return;
    }
    const model = await getExamModelById(id);
    if (!model || !model.isPublished) {
      res.status(404).json({ error: 'النموذج غير موجود أو غير متاح حاليًا.' });
      return;
    }
    res.json({
      model: {
        id: model.id,
        title: model.title,
        description: model.description,
        subject: model.subject,
        term: model.term,
        academicYear: model.academicYear,
        modelType: model.modelType,
        createdAt: model.createdAt,
      },
    });
  } catch (error) {
    console.error('Public meta error:', error);
    res.status(500).json({ error: 'تعذر تحميل بيانات النموذج.' });
  }
});

// Check if initial Super Admin password account can be claimed
app.get('/api/auth/owner-setup-status', async (_req: Request, res: Response) => {
  try {
    const exists = await hasAnySuperAdmin();
    res.json({ canClaimOwner: !exists });
  } catch (error) {
    console.error('Owner setup check error:', error);
    res.status(500).json({ error: 'تعذر التحقق من حالة المنصة.' });
  }
});

// One-time claim for initial SUPER_ADMIN account (locks immediately once any SUPER_ADMIN exists)
app.post('/api/auth/claim-owner', async (req: Request, res: Response) => {
  try {
    const alreadyExists = await hasAnySuperAdmin();
    if (alreadyExists) {
      res
        .status(403)
        .json({ error: 'تم تفعيل حساب المدير الأساسي مسبقًا.' });
      return;
    }

    const { username, email, password } = req.body as Record<string, unknown>;
    if (
      typeof username !== 'string' ||
      username.trim().length < 2 ||
      typeof email !== 'string' ||
      !EMAIL_REGEX.test(email.trim()) ||
      typeof password !== 'string' ||
      password.length < 8
    ) {
      res.status(400).json({
        error:
          'يرجى إدخال اسم مستخدم صحيح وبريد إلكتروني صالح وكلمة مرور من 8 أحرف على الأقل.',
      });
      return;
    }

    const passwordHash = await hashPassword(password);
    const owner = await createPasswordUser({
      username: username.trim(),
      email: email.trim(),
      passwordHash,
      role: 'SUPER_ADMIN',
    });

    await recordAuditLog({
      actorId: owner.id,
      actorName: owner.username,
      actorRole: owner.role,
      action: 'CLAIM_SUPER_ADMIN',
      targetType: 'USER',
      targetLabel: owner.email,
      details: 'تم تفعيل حساب المدير الأساسي (المالك) للمنصة',
    });

    const token = signSessionToken(owner.uid);
    res.status(201).json({ user: owner, token });
  } catch (error) {
    console.error('Claim owner error:', error);
    res.status(500).json({
      error:
        error instanceof Error
          ? error.message
          : 'تعذر تفعيل حساب المدير الأساسي.',
    });
  }
});

// Student self-registration (ALWAYS assigns STUDENT role)
app.post('/api/auth/register', async (req: Request, res: Response) => {
  try {
    const { username, email, password } = req.body as Record<
      string,
      unknown
    >;
    if (typeof username !== 'string' || username.trim().length < 2) {
      res
        .status(400)
        .json({ error: 'يجب أن يكون اسم المستخدم حرفين على الأقل.' });
      return;
    }
    if (typeof email !== 'string' || !EMAIL_REGEX.test(email.trim())) {
      res.status(400).json({ error: 'البريد الإلكتروني غير صالح.' });
      return;
    }
    if (typeof password !== 'string' || password.length < 8) {
      res
        .status(400)
        .json({ error: 'يجب أن تتكون كلمة المرور من 8 أحرف على الأقل.' });
      return;
    }

    const existing = await getUserAuthRecordByEmailOrUsername(email.trim());
    if (existing) {
      res
        .status(409)
        .json({ error: 'البريد الإلكتروني أو اسم المستخدم مسجل بالفعل.' });
      return;
    }

    const passwordHash = await hashPassword(password);
    const user = await createPasswordUser({
      username: username.trim(),
      email: email.trim(),
      passwordHash,
      role: 'STUDENT',
      permissions: DEFAULT_STUDENT_PERMISSIONS,
    });

    const token = signSessionToken(user.uid);
    res.status(201).json({ user, token });
  } catch (error) {
    console.error('Register error:', error);
    res.status(500).json({
      error:
        error instanceof Error ? error.message : 'تعذر إنشاء الحساب حاليًا.',
    });
  }
});

// Email/username + password login
app.post('/api/auth/login', async (req: Request, res: Response) => {
  try {
    const { identifier, password } = req.body as Record<string, unknown>;
    if (
      typeof identifier !== 'string' ||
      !identifier.trim() ||
      typeof password !== 'string' ||
      !password
    ) {
      res
        .status(400)
        .json({ error: 'يرجى إدخال البريد الإلكتروني وكلمة المرور.' });
      return;
    }

    const record = await getUserAuthRecordByEmailOrUsername(identifier);
    if (!record || !record.passwordHash) {
      res.status(401).json({
        error:
          'بيانات الدخول غير صحيحة أو الحساب مرتبط بتسجيل الدخول عبر Google.',
      });
      return;
    }

    const valid = await verifyPassword(password, record.passwordHash);
    if (!valid) {
      res.status(401).json({ error: 'بيانات الدخول غير صحيحة.' });
      return;
    }

    if (!record.isActive) {
      res
        .status(403)
        .json({ error: 'تم تعطيل هذا الحساب من قبل إدارة المنصة.' });
      return;
    }

    const safeUser = await getUserById(record.id);
    if (!safeUser) {
      res.status(404).json({ error: 'الحساب غير موجود.' });
      return;
    }

    const token = signSessionToken(safeUser.uid);
    res.json({ user: safeUser, token });
  } catch (error) {
    console.error('Login error:', error);
    res.status(500).json({ error: 'حدث خطأ أثناء تسجيل الدخول.' });
  }
});

// Forgot password request (stores pending request; never leaks tokens or email existence)
app.post('/api/auth/forgot-password', async (req: Request, res: Response) => {
  try {
    const { email } = req.body as Record<string, unknown>;
    if (typeof email !== 'string' || !EMAIL_REGEX.test(email.trim())) {
      res.status(400).json({ error: 'يرجى إدخال بريد إلكتروني صحيح.' });
      return;
    }

    const record = await getUserAuthRecordByEmailOrUsername(email.trim());
    if (record && record.authProvider === 'password') {
      const placeholderCode = generateOneTimeResetCode();
      const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000);
      await createPasswordResetRequest(
        record.id,
        hashResetToken(placeholderCode),
        'PENDING',
        null,
        expiresAt,
      );
    }

    res.json({
      message:
        'تم تسجيل طلب استعادة كلمة المرور بنجاح. إذا كان البريد الإلكتروني مسجلاً، يمكن للإدارة تزويدك برمز الاستعادة أو استخدام الرمز المستلم أدناه.',
    });
  } catch (error) {
    console.error('Forgot password error:', error);
    res.status(500).json({ error: 'تعذر معالجة طلب استعادة كلمة المرور.' });
  }
});

// Complete password reset with admin-issued one-time recovery code
app.post('/api/auth/reset-password', async (req: Request, res: Response) => {
  try {
    const { email, resetCode, newPassword } = req.body as Record<
      string,
      unknown
    >;
    if (
      typeof email !== 'string' ||
      !EMAIL_REGEX.test(email.trim()) ||
      typeof resetCode !== 'string' ||
      resetCode.trim().length < 6 ||
      typeof newPassword !== 'string' ||
      newPassword.length < 8
    ) {
      res.status(400).json({
        error:
          'يرجى إدخال البريد الإلكتروني ورمز الاستعادة وكلمة المرور الجديدة (8 أحرف على الأقل).',
      });
      return;
    }

    const record = await getUserAuthRecordByEmailOrUsername(email.trim());
    if (!record) {
      res.status(400).json({ error: 'رمز الاستعادة غير صالح أو منتهي الصلاحية.' });
      return;
    }

    const consumed = await verifyAndConsumeResetToken(
      record.id,
      hashResetToken(resetCode.trim().toUpperCase()),
    );

    if (!consumed) {
      res.status(400).json({ error: 'رمز الاستعادة غير صالح أو منتهي الصلاحية.' });
      return;
    }

    const newHash = await hashPassword(newPassword);
    await updateUserPasswordHash(record.id, newHash);

    await recordAuditLog({
      actorId: record.id,
      actorName: record.username,
      actorRole: record.role,
      action: 'SELF_PASSWORD_RESET',
      targetType: 'AUTH',
      targetLabel: record.email,
      details: 'تمت إعادة تعيين كلمة المرور بنجاح باستخدام رمز الاستعادة',
    });

    res.json({ message: 'تم تحديث كلمة المرور بنجاح. يمكنك تسجيل الدخول الآن.' });
  } catch (error) {
    console.error('Reset password error:', error);
    res.status(500).json({ error: 'تعذر إعادة تعيين كلمة المرور.' });
  }
});

// Authenticated current user
app.get('/api/auth/me', requireAuth, (req: AuthRequest, res: Response) => {
  res.json({ user: req.authUser });
});

// Authenticated password change
app.post(
  '/api/auth/change-password',
  requireAuth,
  async (req: AuthRequest, res: Response) => {
    try {
      const user = req.authUser!;
      if (user.authProvider !== 'password') {
        res.status(400).json({
          error: 'الحسابات المسجلة عبر Google تدير كلمة المرور من حساب Google.',
        });
        return;
      }

      const { currentPassword, newPassword } = req.body as Record<
        string,
        unknown
      >;
      if (
        typeof currentPassword !== 'string' ||
        typeof newPassword !== 'string' ||
        newPassword.length < 8
      ) {
        res.status(400).json({
          error: 'يجب إدخال كلمة المرور الحالية وكلمة مرور جديدة (8 أحرف على الأقل).',
        });
        return;
      }

      const record = await getUserAuthRecordByEmailOrUsername(user.email);
      if (!record?.passwordHash) {
        res.status(400).json({ error: 'تعذر التحقق من كلمة المرور الحالية.' });
        return;
      }

      const matches = await verifyPassword(currentPassword, record.passwordHash);
      if (!matches) {
        res.status(401).json({ error: 'كلمة المرور الحالية غير صحيحة.' });
        return;
      }

      const nextHash = await hashPassword(newPassword);
      await updateUserPasswordHash(user.id, nextHash);
      res.json({ message: 'تم تغيير كلمة المرور بنجاح.' });
    } catch (error) {
      console.error('Change password error:', error);
      res.status(500).json({ error: 'تعذر تغيير كلمة المرور.' });
    }
  },
);

// Authenticated models listing (Students see published; Admins see all)
app.get('/api/models', requireAuth, async (req: AuthRequest, res: Response) => {
  try {
    await ensureInitialSeedData();
    const user = req.authUser!;
    const q = typeof req.query.q === 'string' ? req.query.q : undefined;
    const subject =
      typeof req.query.subject === 'string' ? req.query.subject : undefined;
    const term = typeof req.query.term === 'string' ? req.query.term : undefined;
    const modelType =
      typeof req.query.modelType === 'string' ? req.query.modelType : undefined;

    const includeUnpublished =
      user.role === 'SUPER_ADMIN' || user.role === 'ADMIN';

    const models = await listExamModels({
      q,
      subject,
      term,
      modelType,
      includeUnpublished,
    });
    res.json({ models });
  } catch (error) {
    console.error('Authenticated models error:', error);
    res.status(500).json({ error: 'تعذر تحميل النماذج.' });
  }
});

// Authenticated single model metadata
app.get(
  '/api/models/:id',
  requireAuth,
  async (req: AuthRequest, res: Response) => {
    try {
      const id = parsePositiveInt(req.params.id);
      if (!id) {
        res.status(400).json({ error: 'معرف النموذج غير صالح.' });
        return;
      }
      const model = await getExamModelById(id);
      if (!model) {
        res.status(404).json({ error: 'النموذج غير موجود.' });
        return;
      }
      if (!model.isPublished && req.authUser!.role === 'STUDENT') {
        res.status(403).json({ error: 'هذا النموذج غير متاح للنشر حاليًا.' });
        return;
      }
      const { pdfStorageKey: _hidden, ...safeModel } = model;
      res.json({ model: safeModel });
    } catch (error) {
      console.error('Get single model error:', error);
      res.status(500).json({ error: 'تعذر تحميل بيانات النموذج.' });
    }
  },
);

// Protected Private Storage PDF stream (Strictly requires valid login)
app.get(
  '/api/models/:id/pdf',
  requireAuth,
  async (req: AuthRequest, res: Response) => {
    try {
      const id = parsePositiveInt(req.params.id);
      if (!id) {
        res.status(400).json({ error: 'معرف النموذج غير صالح.' });
        return;
      }
      const model = await getExamModelById(id);
      if (!model) {
        res.status(404).json({ error: 'النموذج غير موجود.' });
        return;
      }
      if (!model.isPublished && req.authUser!.role === 'STUDENT') {
        res.status(403).json({ error: 'غير مصرح بعرض هذا النموذج.' });
        return;
      }

      const mode = req.query.mode === 'download' ? 'download' : 'preview';
      const pdfBuffer = await readPrivatePdf(model.pdfStorageKey);

      if (mode === 'download') {
        await incrementModelCounter(model.id, 'downloadCount');
      } else {
        await incrementModelCounter(model.id, 'viewCount');
      }

      const safeFilename = encodeURIComponent(
        model.pdfOriginalName || `model-${model.id}.pdf`,
      );
      res.setHeader('Content-Type', 'application/pdf');
      res.setHeader('Cache-Control', 'no-store');
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader(
        'Content-Disposition',
        `${mode === 'download' ? 'attachment' : 'inline'}; filename*=UTF-8''${safeFilename}`,
      );
      res.send(pdfBuffer);
    } catch (error) {
      console.error('PDF stream error:', error);
      res.status(500).json({ error: 'تعذر قراءة ملف PDF المطلوب.' });
    }
  },
);

// Admin & Super Admin dashboard statistics
app.get(
  '/api/admin/stats',
  requireAuth,
  requireRole(['ADMIN', 'SUPER_ADMIN']),
  async (_req: AuthRequest, res: Response) => {
    try {
      const stats = await getAdminStats();
      res.json({ stats });
    } catch (error) {
      console.error('Admin stats error:', error);
      res.status(500).json({ error: 'تعذر تحميل الإحصائيات.' });
    }
  },
);

// Admin & Super Admin: Create new model + PDF upload
app.post(
  '/api/admin/models',
  requireAuth,
  requireRole(['ADMIN', 'SUPER_ADMIN']),
  requireAdminPermission('canManageModels'),
  requireAdminPermission('canUploadPdf'),
  upload.single('pdf'),
  async (req: AuthRequest, res: Response) => {
    try {
      const actor = req.authUser!;
      const file = req.file;
      if (!file) {
        res.status(400).json({ error: 'يرجى إرفاق ملف PDF للنموذج.' });
        return;
      }

      const { title, description, subject, term, academicYear, modelType, isPublished } =
        req.body as Record<string, string | undefined>;

      if (!title?.trim() || !subject?.trim() || !term?.trim()) {
        res.status(400).json({
          error: 'يرجى إدخال عنوان النموذج والمادة الدراسية والترم.',
        });
        return;
      }

      const { storageKey, sizeBytes } = await savePrivatePdf(file.buffer);

      const created = await createExamModel({
        title: title.trim(),
        description: (description ?? '').trim(),
        subject: subject.trim(),
        term: term.trim(),
        academicYear: (academicYear || '2027').trim(),
        modelType: (modelType || 'نموذج استرشادي').trim(),
        pdfStorageKey: storageKey,
        pdfOriginalName: file.originalname || 'model-2027.pdf',
        pdfSizeBytes: sizeBytes,
        isPublished: isPublished !== 'false',
        uploadedById: actor.id,
      });

      await recordAuditLog({
        actorId: actor.id,
        actorName: actor.username,
        actorRole: actor.role,
        action: 'CREATE_MODEL',
        targetType: 'MODEL',
        targetLabel: created.title,
        details: `إضافة نموذج جديد في مادة ${created.subject} (${created.term})`,
      });

      const { pdfStorageKey: _hidden, ...safeCreated } = created;
      res.status(201).json({ model: safeCreated });
    } catch (error) {
      console.error('Create model error:', error);
      res.status(500).json({
        error: error instanceof Error ? error.message : 'تعذر إضافة النموذج.',
      });
    }
  },
);

// Admin & Super Admin: Update model (with optional PDF replacement)
app.patch(
  '/api/admin/models/:id',
  requireAuth,
  requireRole(['ADMIN', 'SUPER_ADMIN']),
  requireAdminPermission('canManageModels'),
  upload.single('pdf'),
  async (req: AuthRequest, res: Response) => {
    try {
      const actor = req.authUser!;
      const id = parsePositiveInt(req.params.id);
      if (!id) {
        res.status(400).json({ error: 'معرف النموذج غير صالح.' });
        return;
      }

      const existing = await getExamModelById(id);
      if (!existing) {
        res.status(404).json({ error: 'النموذج غير موجود.' });
        return;
      }

      const { title, description, subject, term, academicYear, modelType, isPublished } =
        req.body as Record<string, string | undefined>;

      const updates: Parameters<typeof updateExamModel>[1] = {};
      if (title?.trim()) updates.title = title.trim();
      if (typeof description === 'string') updates.description = description.trim();
      if (subject?.trim()) updates.subject = subject.trim();
      if (term?.trim()) updates.term = term.trim();
      if (academicYear?.trim()) updates.academicYear = academicYear.trim();
      if (modelType?.trim()) updates.modelType = modelType.trim();
      if (typeof isPublished === 'string') {
        updates.isPublished = isPublished !== 'false';
      }

      if (req.file) {
        if (actor.role !== 'SUPER_ADMIN' && !actor.permissions.canUploadPdf) {
          res
            .status(403)
            .json({ error: 'صلاحياتك لا تسمح باستبدال ملف PDF.' });
          return;
        }
        const saved = await savePrivatePdf(req.file.buffer);
        await deletePrivatePdf(existing.pdfStorageKey);
        updates.pdfStorageKey = saved.storageKey;
        updates.pdfOriginalName = req.file.originalname || existing.pdfOriginalName;
        updates.pdfSizeBytes = saved.sizeBytes;
      }

      const updated = await updateExamModel(id, updates);
      if (!updated) {
        res.status(404).json({ error: 'تعذر تحديث النموذج.' });
        return;
      }

      await recordAuditLog({
        actorId: actor.id,
        actorName: actor.username,
        actorRole: actor.role,
        action: 'UPDATE_MODEL',
        targetType: 'MODEL',
        targetLabel: updated.title,
        details: `تعديل بيانات النموذج (${updated.subject} - ${updated.term})`,
      });

      const { pdfStorageKey: _hidden, ...safeUpdated } = updated;
      res.json({ model: safeUpdated });
    } catch (error) {
      console.error('Update model error:', error);
      res.status(500).json({
        error: error instanceof Error ? error.message : 'تعذر تعديل النموذج.',
      });
    }
  },
);

// Admin & Super Admin: Delete model
app.delete(
  '/api/admin/models/:id',
  requireAuth,
  requireRole(['ADMIN', 'SUPER_ADMIN']),
  requireAdminPermission('canManageModels'),
  async (req: AuthRequest, res: Response) => {
    try {
      const actor = req.authUser!;
      const id = parsePositiveInt(req.params.id);
      if (!id) {
        res.status(400).json({ error: 'معرف النموذج غير صالح.' });
        return;
      }

      const deleted = await deleteExamModelById(id);
      if (!deleted) {
        res.status(404).json({ error: 'النموذج غير موجود.' });
        return;
      }

      await deletePrivatePdf(deleted.pdfStorageKey);
      await recordAuditLog({
        actorId: actor.id,
        actorName: actor.username,
        actorRole: actor.role,
        action: 'DELETE_MODEL',
        targetType: 'MODEL',
        targetLabel: deleted.title,
        details: `حذف النموذج وملفه من الخادم`,
      });

      res.json({ success: true });
    } catch (error) {
      console.error('Delete model error:', error);
      res.status(500).json({ error: 'تعذر حذف النموذج.' });
    }
  },
);

// Admin & Super Admin: List & search users
app.get(
  '/api/admin/users',
  requireAuth,
  requireRole(['ADMIN', 'SUPER_ADMIN']),
  async (req: AuthRequest, res: Response) => {
    try {
      const q = typeof req.query.q === 'string' ? req.query.q : undefined;
      const role =
        typeof req.query.role === 'string' ? req.query.role : undefined;
      const list = await listUsersAdmin(q, role);
      res.json({ users: list });
    } catch (error) {
      console.error('List users error:', error);
      res.status(500).json({ error: 'تعذر تحميل المستخدمين.' });
    }
  },
);

// Admin & Super Admin: Enable/Disable account
app.patch(
  '/api/admin/users/:id/status',
  requireAuth,
  requireRole(['ADMIN', 'SUPER_ADMIN']),
  async (req: AuthRequest, res: Response) => {
    try {
      const actor = req.authUser!;
      const targetId = parsePositiveInt(req.params.id);
      if (!targetId) {
        res.status(400).json({ error: 'معرف المستخدم غير صالح.' });
        return;
      }

      const { isActive } = req.body as { isActive?: unknown };
      if (typeof isActive !== 'boolean') {
        res.status(400).json({ error: 'قيمة الحالة غير صالحة.' });
        return;
      }

      const target = await getUserById(targetId);
      if (!target) {
        res.status(404).json({ error: 'المستخدم غير موجود.' });
        return;
      }

      if (target.role === 'SUPER_ADMIN') {
        res
          .status(403)
          .json({ error: 'لا يمكن تعطيل حساب المالك الأساسي (SUPER ADMIN).' });
        return;
      }

      if (target.id === actor.id) {
        res.status(400).json({ error: 'لا يمكنك تعطيل حسابك الشخصي.' });
        return;
      }

      if (target.role === 'ADMIN' && actor.role !== 'SUPER_ADMIN') {
        res.status(403).json({
          error: 'المدير الأساسي فقط يملك صلاحية تعطيل مدير آخر.',
        });
        return;
      }

      if (
        target.role === 'STUDENT' &&
        actor.role !== 'SUPER_ADMIN' &&
        !actor.permissions.canManageStudents
      ) {
        res
          .status(403)
          .json({ error: 'صلاحياتك لا تسمح بإدارة حسابات الطلاب.' });
        return;
      }

      const updated = await setUserActiveStatus(targetId, isActive);
      await recordAuditLog({
        actorId: actor.id,
        actorName: actor.username,
        actorRole: actor.role,
        action: isActive ? 'ACTIVATE_USER' : 'DISABLE_USER',
        targetType: 'USER',
        targetLabel: `${target.username} (${target.email})`,
        details: isActive ? 'تفعيل حساب المستخدم' : 'تعطيل حساب المستخدم',
      });

      res.json({ user: updated });
    } catch (error) {
      console.error('Toggle user status error:', error);
      res.status(500).json({ error: 'تعذر تحديث حالة الحساب.' });
    }
  },
);

// Admin & Super Admin: Delete user
app.delete(
  '/api/admin/users/:id',
  requireAuth,
  requireRole(['ADMIN', 'SUPER_ADMIN']),
  async (req: AuthRequest, res: Response) => {
    try {
      const actor = req.authUser!;
      const targetId = parsePositiveInt(req.params.id);
      if (!targetId) {
        res.status(400).json({ error: 'معرف المستخدم غير صالح.' });
        return;
      }

      const target = await getUserById(targetId);
      if (!target) {
        res.status(404).json({ error: 'المستخدم غير موجود.' });
        return;
      }

      if (target.role === 'SUPER_ADMIN') {
        res
          .status(403)
          .json({ error: 'لا يمكن حذف حساب المالك الأساسي (SUPER ADMIN).' });
        return;
      }

      if (target.id === actor.id) {
        res.status(400).json({ error: 'لا يمكنك حذف حسابك الشخصي.' });
        return;
      }

      if (target.role === 'ADMIN' && actor.role !== 'SUPER_ADMIN') {
        res.status(403).json({
          error: 'المدير الأساسي فقط يملك صلاحية حذف مدير آخر.',
        });
        return;
      }

      if (
        target.role === 'STUDENT' &&
        actor.role !== 'SUPER_ADMIN' &&
        !actor.permissions.canManageStudents
      ) {
        res
          .status(403)
          .json({ error: 'صلاحياتك لا تسمح بحذف حسابات الطلاب.' });
        return;
      }

      await deleteUserById(targetId);
      await recordAuditLog({
        actorId: actor.id,
        actorName: actor.username,
        actorRole: actor.role,
        action: 'DELETE_USER',
        targetType: 'USER',
        targetLabel: `${target.username} (${target.email})`,
        details: `حذف حساب (${target.role}) نهائيًا`,
      });

      res.json({ success: true });
    } catch (error) {
      console.error('Delete user error:', error);
      res.status(500).json({ error: 'تعذر حذف الحساب.' });
    }
  },
);

// Admin & Super Admin: View password reset requests
app.get(
  '/api/admin/password-resets',
  requireAuth,
  requireRole(['ADMIN', 'SUPER_ADMIN']),
  requireAdminPermission('canResetPasswords'),
  async (_req: AuthRequest, res: Response) => {
    try {
      const requests = await listPendingPasswordResetRequests();
      res.json({ requests });
    } catch (error) {
      console.error('List password resets error:', error);
      res.status(500).json({ error: 'تعذر تحميل طلبات استعادة كلمة المرور.' });
    }
  },
);

// Admin & Super Admin: Issue one-time password recovery code for a user
app.post(
  '/api/admin/users/:id/issue-reset-code',
  requireAuth,
  requireRole(['ADMIN', 'SUPER_ADMIN']),
  requireAdminPermission('canResetPasswords'),
  async (req: AuthRequest, res: Response) => {
    try {
      const actor = req.authUser!;
      const targetId = parsePositiveInt(req.params.id);
      if (!targetId) {
        res.status(400).json({ error: 'معرف المستخدم غير صالح.' });
        return;
      }

      const target = await getUserById(targetId);
      if (!target) {
        res.status(404).json({ error: 'المستخدم غير موجود.' });
        return;
      }

      if (target.role === 'SUPER_ADMIN' && actor.role !== 'SUPER_ADMIN') {
        res
          .status(403)
          .json({ error: 'لا يمكن إصدار رمز استعادة للمالك الأساسي.' });
        return;
      }

      if (target.role === 'ADMIN' && actor.role !== 'SUPER_ADMIN') {
        res.status(403).json({
          error: 'المدير الأساسي فقط يمكنه إعادة تعيين كلمة مرور مدير آخر.',
        });
        return;
      }

      const rawCode = generateOneTimeResetCode();
      const expiresAt = new Date(Date.now() + 30 * 60 * 1000);
      await createPasswordResetRequest(
        target.id,
        hashResetToken(rawCode),
        'ISSUED',
        actor.id,
        expiresAt,
      );

      await recordAuditLog({
        actorId: actor.id,
        actorName: actor.username,
        actorRole: actor.role,
        action: 'ISSUE_RESET_CODE',
        targetType: 'AUTH',
        targetLabel: target.email,
        details: 'إصدار رمز استعادة كلمة مرور صالح لمدة 30 دقيقة',
      });

      res.json({
        resetCode: rawCode,
        expiresAt,
        email: target.email,
      });
    } catch (error) {
      console.error('Issue reset code error:', error);
      res.status(500).json({ error: 'تعذر إصدار رمز الاستعادة.' });
    }
  },
);

// Admin & Super Admin: View audit logs
app.get(
  '/api/admin/audit-logs',
  requireAuth,
  requireRole(['ADMIN', 'SUPER_ADMIN']),
  requireAdminPermission('canViewAuditLogs'),
  async (_req: AuthRequest, res: Response) => {
    try {
      const logs = await listAuditLogs(150);
      res.json({ logs });
    } catch (error) {
      console.error('Audit logs error:', error);
      res.status(500).json({ error: 'تعذر تحميل سجل العمليات الإدارية.' });
    }
  },
);

// SUPER_ADMIN ONLY: Create a new Admin directly (unlimited number of admins)
app.post(
  '/api/super-admin/admins',
  requireAuth,
  requireRole(['SUPER_ADMIN']),
  async (req: AuthRequest, res: Response) => {
    try {
      const actor = req.authUser!;
      const { username, email, password, permissions } = req.body as {
        username?: unknown;
        email?: unknown;
        password?: unknown;
        permissions?: unknown;
      };

      if (typeof username !== 'string' || username.trim().length < 2) {
        res
          .status(400)
          .json({ error: 'يرجى إدخال اسم مستخدم صحيح للمدير الجديد.' });
        return;
      }
      if (typeof email !== 'string' || !EMAIL_REGEX.test(email.trim())) {
        res.status(400).json({ error: 'البريد الإلكتروني غير صالح.' });
        return;
      }
      if (typeof password !== 'string' || password.length < 8) {
        res
          .status(400)
          .json({ error: 'يجب أن تكون كلمة المرور 8 أحرف على الأقل.' });
        return;
      }

      const existing = await getUserAuthRecordByEmailOrUsername(email.trim());
      if (existing) {
        res
          .status(409)
          .json({ error: 'يوجد حساب مسجل بهذا البريد الإلكتروني بالفعل.' });
        return;
      }

      const cleanPermissions = sanitizePermissions(
        permissions,
        DEFAULT_ADMIN_PERMISSIONS,
      );
      const passwordHash = await hashPassword(password);
      const newAdmin = await createPasswordUser({
        username: username.trim(),
        email: email.trim(),
        passwordHash,
        role: 'ADMIN',
        permissions: cleanPermissions,
      });

      await recordAuditLog({
        actorId: actor.id,
        actorName: actor.username,
        actorRole: actor.role,
        action: 'CREATE_ADMIN',
        targetType: 'USER',
        targetLabel: `${newAdmin.username} (${newAdmin.email})`,
        details: 'إضافة مدير جديد بصلاحيات مخصصة',
      });

      res.status(201).json({ user: newAdmin });
    } catch (error) {
      console.error('Create admin error:', error);
      res.status(500).json({ error: 'تعذر إضافة المدير الجديد.' });
    }
  },
);

// SUPER_ADMIN ONLY: Promote student to Admin OR revoke Admin to Student
app.patch(
  '/api/super-admin/users/:id/role',
  requireAuth,
  requireRole(['SUPER_ADMIN']),
  async (req: AuthRequest, res: Response) => {
    try {
      const actor = req.authUser!;
      const targetId = parsePositiveInt(req.params.id);
      if (!targetId) {
        res.status(400).json({ error: 'معرف المستخدم غير صالح.' });
        return;
      }

      const { role, permissions } = req.body as {
        role?: unknown;
        permissions?: unknown;
      };

      if (role !== 'ADMIN' && role !== 'STUDENT') {
        res.status(400).json({
          error: 'الصلاحية المستهدفة يجب أن تكون ADMIN أو STUDENT فقط.',
        });
        return;
      }

      const target = await getUserById(targetId);
      if (!target) {
        res.status(404).json({ error: 'المستخدم غير موجود.' });
        return;
      }

      if (target.role === 'SUPER_ADMIN') {
        res
          .status(403)
          .json({ error: 'لا يمكن تغيير صلاحيات حساب المالك الأساسي.' });
        return;
      }

      const nextPermissions =
        role === 'ADMIN'
          ? sanitizePermissions(permissions, DEFAULT_ADMIN_PERMISSIONS)
          : DEFAULT_STUDENT_PERMISSIONS;

      const updated = await updateUserRoleAndPermissions(
        targetId,
        role,
        nextPermissions,
      );

      await recordAuditLog({
        actorId: actor.id,
        actorName: actor.username,
        actorRole: actor.role,
        action: role === 'ADMIN' ? 'PROMOTE_TO_ADMIN' : 'REVOKE_ADMIN',
        targetType: 'USER',
        targetLabel: `${target.username} (${target.email})`,
        details:
          role === 'ADMIN'
            ? 'ترقية الحساب إلى صلاحية مدير (ADMIN)'
            : 'إلغاء صلاحية المدير وإرجاعه إلى طالب (STUDENT)',
      });

      res.json({ user: updated });
    } catch (error) {
      console.error('Update role error:', error);
      res.status(500).json({ error: 'تعذر تحديث صلاحية المستخدم.' });
    }
  },
);

// SUPER_ADMIN ONLY: Customize existing Admin permissions
app.patch(
  '/api/super-admin/users/:id/permissions',
  requireAuth,
  requireRole(['SUPER_ADMIN']),
  async (req: AuthRequest, res: Response) => {
    try {
      const actor = req.authUser!;
      const targetId = parsePositiveInt(req.params.id);
      if (!targetId) {
        res.status(400).json({ error: 'معرف المستخدم غير صالح.' });
        return;
      }

      const target = await getUserById(targetId);
      if (!target) {
        res.status(404).json({ error: 'المستخدم غير موجود.' });
        return;
      }

      if (target.role !== 'ADMIN') {
        res
          .status(400)
          .json({ error: 'تخصيص الصلاحيات متاح لحسابات المديرين فقط.' });
        return;
      }

      const nextPermissions = sanitizePermissions(
        (req.body as { permissions?: unknown }).permissions,
        target.permissions,
      );

      const updated = await updateUserRoleAndPermissions(
        targetId,
        'ADMIN',
        nextPermissions,
      );

      await recordAuditLog({
        actorId: actor.id,
        actorName: actor.username,
        actorRole: actor.role,
        action: 'UPDATE_ADMIN_PERMISSIONS',
        targetType: 'USER',
        targetLabel: `${target.username} (${target.email})`,
        details: 'تحديث الصلاحيات التفصيلية للمدير',
      });

      res.json({ user: updated });
    } catch (error) {
      console.error('Update permissions error:', error);
      res.status(500).json({ error: 'تعذر تحديث الصلاحيات.' });
    }
  },
);

// Multer & API error handler
app.use(
  (
    err: unknown,
    _req: Request,
    res: Response,
    _next: express.NextFunction,
  ) => {
    if (err instanceof multer.MulterError) {
      if (err.code === 'LIMIT_FILE_SIZE') {
        res
          .status(400)
          .json({ error: 'حجم ملف PDF يتجاوز الحد الأقصى المسموح (25 ميجابايت).' });
        return;
      }
      res.status(400).json({ error: 'حدث خطأ أثناء رفع الملف.' });
      return;
    }
    if (err instanceof Error) {
      res.status(400).json({ error: err.message });
      return;
    }
    res.status(500).json({ error: 'حدث خطأ غير متوقع في الخادم.' });
  },
);

async function startServer() {
  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true, hmr: false, ws: false },
      appType: 'spa',
    });

    app.get('/@vite/client', async (_req: Request, res: Response, next) => {
      try {
        const result = await vite.transformRequest('/@vite/client');
        if (!result) {
          next();
          return;
        }
        const safeCode = result.code.replace(
          'transport.connect(createHMRHandler(handleMessage));',
          '/* HMR disabled */',
        );
        res
          .status(200)
          .set({ 'Content-Type': 'application/javascript; charset=utf-8' })
          .send(safeCode);
      } catch {
        next();
      }
    });

    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', async (_req: Request, res: Response) => {
      try {
        const html = await fs.readFile(
          path.join(distDir, 'index.html'),
          'utf8',
        );
        res.status(200).set({ 'Content-Type': 'text/html' }).end(html);
      } catch {
        res.status(404).send('Not Found');
      }
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`OMAR EDUCATIONAL server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer();
