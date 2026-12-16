import { MongoServerError, ObjectId } from 'mongodb';
import { z } from 'zod';
import type { AccessTokenService, Principal } from '../http/auth.ts';
import { HttpError, unauthorized } from '../http/errors.ts';
import type { UserDocument, UsersRepo } from '../repos/users.repo.ts';
import type { PasswordService } from './password.service.ts';
import type { SessionStore } from './session.store.ts';

export const credentialsSchema = z.strictObject({
  email: z
    .email()
    .max(254)
    .transform((email) => email.toLowerCase()),
  password: z.string().min(12).max(256),
});

export type Credentials = z.infer<typeof credentialsSchema>;

export interface SessionTokens {
  accessToken: string;
  refreshToken: string;
  user: { id: string; email: string; role: Principal['role'] };
}

export class AuthService {
  private readonly users: UsersRepo;
  private readonly passwords: PasswordService;
  private readonly sessions: SessionStore;
  private readonly accessTokens: AccessTokenService;
  private readonly adminEmails: ReadonlySet<string>;

  constructor(deps: {
    users: UsersRepo;
    passwords: PasswordService;
    sessions: SessionStore;
    accessTokens: AccessTokenService;
    adminEmails: ReadonlySet<string>;
  }) {
    this.users = deps.users;
    this.passwords = deps.passwords;
    this.sessions = deps.sessions;
    this.accessTokens = deps.accessTokens;
    this.adminEmails = deps.adminEmails;
  }

  async register({ email, password }: Credentials): Promise<SessionTokens> {
    const user: UserDocument = {
      _id: new ObjectId(),
      email,
      passwordHash: await this.passwords.hash(password),
      role: this.adminEmails.has(email) ? 'admin' : 'user',
      createdAt: new Date(),
    };
    await this.users.insert(user).catch((error: unknown) => {
      if (error instanceof MongoServerError && error.code === 11000)
        throw new HttpError(409, 'email_taken');
      throw error;
    });
    return this.startSession(user);
  }

  async login({ email, password }: Credentials): Promise<SessionTokens> {
    const user = await this.users.findByEmail(email);
    if (!(await this.passwords.verify(user?.passwordHash, password)) || !user) {
      throw new HttpError(401, 'invalid_credentials');
    }
    return this.startSession(user);
  }

  async refresh(refreshToken: string): Promise<SessionTokens> {
    const result = await this.sessions.rotate(refreshToken);
    if (result.status !== 'ok') throw unauthorized();
    const user = await this.users.findById(result.userId);
    if (!user) throw unauthorized();
    return { ...(await this.issueAccess(user)), refreshToken: result.token };
  }

  logout(refreshToken: string): Promise<void> {
    return this.sessions.revoke(refreshToken);
  }

  private async startSession(user: UserDocument): Promise<SessionTokens> {
    return {
      ...(await this.issueAccess(user)),
      refreshToken: await this.sessions.issue(user._id.toHexString()),
    };
  }

  private async issueAccess(user: UserDocument) {
    const id = user._id.toHexString();
    return {
      accessToken: await this.accessTokens.issue({ userId: id, role: user.role }),
      user: { id, email: user.email, role: user.role },
    };
  }
}
