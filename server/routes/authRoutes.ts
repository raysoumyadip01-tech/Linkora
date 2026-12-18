import express from 'express';
import crypto from 'node:crypto';
import {
  createUser,
  deleteUserAccount,
  findUserByEmail,
  findUserWithPasswordById,
  getDatabaseStatus,
  getUserPreferences,
  recordSecurityEvent,
  updateUserPassword,
  updateUserProfile,
  upsertUserPreferences,
} from '../db/client.ts';
import {
  clearUserSession,
  establishUserSession,
  hashPassword,
  requireAuth,
  verifyPassword,
  verifySameOrigin,
} from '../security/auth.ts';
import { createRateLimiter } from '../security/rateLimit.ts';

export const authRouter = express.Router();

const authRateLimit = createRateLimiter({
  windowMs: 60 * 1000,
  maxRequests: 10,
  message: 'Too many attempts. Please wait a minute before trying again.',
});

// 1. Register
authRouter.post('/register', verifySameOrigin, authRateLimit, async (req, res) => {
  try {
    const dbStatus = await getDatabaseStatus();
    if (!dbStatus.connected) {
      res.status(503).json({
        error: 'Account creation is currently unavailable. You can continue scanning freely as a Guest.',
      });
      return;
    }

    const { email, password, fullName } = req.body ?? {};

    if (!email || typeof email !== 'string' || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) {
      res.status(400).json({ error: 'Please enter a valid email address.' });
      return;
    }

    if (!password || typeof password !== 'string' || password.length < 8) {
      res.status(400).json({ error: 'Password must be at least 8 characters long.' });
      return;
    }

    const existing = await findUserByEmail(email);
    if (existing) {
      res.status(409).json({ error: 'An account with this email address already exists.' });
      return;
    }

    const userId = crypto.randomUUID();
    const passwordHash = await hashPassword(password);
    const cleanName = typeof fullName === 'string' && fullName.trim() ? fullName.trim().slice(0, 120) : null;
    const user = await createUser(userId, email, passwordHash, cleanName);
    await upsertUserPreferences(user.id, { theme: 'light' });

    await establishUserSession(res, user.id, req);

    res.status(201).json({
      message: 'Account created successfully.',
      user,
      preferences: { theme: 'light' },
    });
  } catch (err) {
    console.error('[Auth Error - Register]:', err instanceof Error ? err.message : 'Unknown error');
    res.status(500).json({ error: 'Could not create account right now. Please try again later.' });
  }
});

// 2. Login
authRouter.post('/login', verifySameOrigin, authRateLimit, async (req, res) => {
  try {
    const dbStatus = await getDatabaseStatus();
    if (!dbStatus.connected) {
      res.status(503).json({
        error: 'Account sign-in is currently unavailable. You can continue scanning freely as a Guest.',
      });
      return;
    }

    const { email, password } = req.body ?? {};

    if (!email || !password || typeof email !== 'string' || typeof password !== 'string') {
      res.status(400).json({ error: 'Please provide both your email and password.' });
      return;
    }

    const userRecord = await findUserByEmail(email);
    if (!userRecord) {
      res.status(401).json({ error: 'Invalid email or password.' });
      return;
    }

    const valid = await verifyPassword(password, userRecord.password_hash);
    if (!valid) {
      res.status(401).json({ error: 'Invalid email or password.' });
      return;
    }

    await establishUserSession(res, userRecord.id, req);
    const preferences = await getUserPreferences(userRecord.id);

    res.json({
      message: 'Signed in successfully.',
      user: {
        id: userRecord.id,
        email: userRecord.email,
        fullName: userRecord.full_name,
        createdAt: userRecord.created_at,
      },
      preferences,
    });
  } catch (err) {
    console.error('[Auth Error - Login]:', err instanceof Error ? err.message : 'Unknown error');
    res.status(500).json({ error: 'Sign-in is temporarily unavailable. Please try again later.' });
  }
});

// 3. Logout
authRouter.post('/logout', verifySameOrigin, async (req, res) => {
  try {
    await clearUserSession(req, res);
    res.json({ message: 'Signed out successfully.' });
  } catch {
    res.status(500).json({ error: 'Could not sign out cleanly.' });
  }
});

// 4. Current User (Me)
authRouter.get('/me', async (req, res) => {
  if (req.user) {
    const preferences = await getUserPreferences(req.user.id);
    res.json({ user: req.user, isGuest: false, preferences });
  } else {
    res.json({ user: null, isGuest: true, preferences: null });
  }
});

// 5. Update Profile Name
authRouter.patch('/profile', verifySameOrigin, requireAuth, async (req, res) => {
  try {
    const { fullName } = req.body ?? {};
    if (fullName !== undefined && fullName !== null && typeof fullName !== 'string') {
      res.status(400).json({ error: 'Please enter a valid profile name.' });
      return;
    }

    const cleanName = typeof fullName === 'string' && fullName.trim() ? fullName.trim().slice(0, 120) : null;
    const updatedUser = await updateUserProfile(req.user!.id, cleanName);
    if (!updatedUser) {
      res.status(404).json({ error: 'Account record could not be found.' });
      return;
    }

    res.json({ user: updatedUser });
  } catch (err) {
    console.error('[Auth Error - Profile]:', err instanceof Error ? err.message : 'Unknown error');
    res.status(500).json({ error: 'Could not update your profile right now.' });
  }
});

// 6. Change Password
authRouter.post('/change-password', verifySameOrigin, requireAuth, authRateLimit, async (req, res) => {
  try {
    const { currentPassword, newPassword } = req.body ?? {};
    if (!currentPassword || !newPassword || typeof currentPassword !== 'string' || typeof newPassword !== 'string') {
      res.status(400).json({ error: 'Please enter both your current password and new password.' });
      return;
    }

    if (newPassword.length < 8) {
      res.status(400).json({ error: 'New password must be at least 8 characters long.' });
      return;
    }

    if (currentPassword === newPassword) {
      res.status(400).json({ error: 'Please choose a new password different from your current password.' });
      return;
    }

    const record = await findUserWithPasswordById(req.user!.id);
    if (!record) {
      res.status(404).json({ error: 'Account record could not be found.' });
      return;
    }

    const valid = await verifyPassword(currentPassword, record.password_hash);
    if (!valid) {
      res.status(401).json({ error: 'Your current password is incorrect.' });
      return;
    }

    const newHash = await hashPassword(newPassword);
    const updated = await updateUserPassword(req.user!.id, newHash);
    if (!updated) {
      res.status(500).json({ error: 'Could not update your password right now.' });
      return;
    }

    await recordSecurityEvent(
      req.user!.id,
      'password_changed',
      req.ip || null,
      req.headers['user-agent'] || null,
      { timestamp: new Date().toISOString() }
    );

    res.json({ message: 'Your password has been updated.' });
  } catch (err) {
    console.error('[Auth Error - Password]:', err instanceof Error ? err.message : 'Unknown error');
    res.status(500).json({ error: 'Could not update your password right now.' });
  }
});

// 7. Get & Update Theme / User Preferences
authRouter.get('/preferences', requireAuth, async (req, res) => {
  try {
    const preferences = await getUserPreferences(req.user!.id);
    res.json({ preferences });
  } catch {
    res.status(500).json({ error: 'Could not load your saved preferences right now.' });
  }
});

authRouter.put('/preferences', verifySameOrigin, requireAuth, async (req, res) => {
  try {
    const { theme } = req.body ?? {};
    if (theme !== 'light' && theme !== 'dark') {
      res.status(400).json({ error: 'Unsupported theme preference.' });
      return;
    }
    const saved = await upsertUserPreferences(req.user!.id, { theme });
    res.json({ preferences: saved });
  } catch {
    res.status(500).json({ error: 'Could not save your preferences right now.' });
  }
});

// 8. Delete Account (explicit confirmation + current password required)
authRouter.delete('/account', verifySameOrigin, requireAuth, authRateLimit, async (req, res) => {
  try {
    const { password, confirmation } = req.body ?? {};
    if (confirmation !== 'DELETE') {
      res.status(400).json({ error: 'Please type DELETE to confirm account deletion.' });
      return;
    }

    if (!password || typeof password !== 'string') {
      res.status(400).json({ error: 'Please enter your current password to delete your account.' });
      return;
    }

    const record = await findUserWithPasswordById(req.user!.id);
    if (!record) {
      res.status(404).json({ error: 'Account record could not be found.' });
      return;
    }

    const valid = await verifyPassword(password, record.password_hash);
    if (!valid) {
      res.status(401).json({ error: 'Your password is incorrect.' });
      return;
    }

    const deleted = await deleteUserAccount(req.user!.id);
    if (!deleted) {
      res.status(500).json({ error: 'Could not delete your account right now.' });
      return;
    }

    await clearUserSession(req, res, { skipAuditEvent: true });
    res.json({ success: true, message: 'Your account and saved data have been deleted.' });
  } catch (err) {
    console.error('[Auth Error - Delete Account]:', err instanceof Error ? err.message : 'Unknown error');
    res.status(500).json({ error: 'Could not delete your account right now.' });
  }
});
