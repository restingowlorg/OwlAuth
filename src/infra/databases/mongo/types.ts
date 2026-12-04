import { ObjectId } from "mongodb";

export interface IMongoMagicLinkDoc {
  _id?: ObjectId;
  user_id: ObjectId;
  lookup_key: string;
  token_hash: string;
  expires_at: Date;
  used_at: Date | null;
  created_at: Date;
  updated_at: Date;
  /**
   * The user's `magic_link_epoch` when the link was issued. A link whose epoch is below the
   * user's current one was issued before a password recovery and is treated as revoked.
   * Absent counts as 0.
   */
  issued_epoch?: number;
}

export interface IMongoUserDoc {
  _id?: ObjectId; // MongoDB ObjectId (optional when inserting)
  email: string;
  username: string;
  password: string;
  created_at?: Date; // optional timestamps
  updated_at?: Date;
  /**
   * Per-purpose counter of action tokens issued to this user, keyed by purpose. Written by
   * the action token repository; absent until the user's first token is issued.
   */
  action_token_seq?: Partial<Record<string, number>>;
  /**
   * Incremented in the same single-document update that writes a recovered password. Magic
   * links issued under an earlier value are no longer accepted. Absent counts as 0.
   */
  magic_link_epoch?: number;
}

export interface IMongoActionTokenDoc {
  _id?: ObjectId;
  user_id: ObjectId;
  purpose: string;
  selector: string;
  token_hash: string;
  expires_at: Date;
  used_at: Date | null;
  created_at: Date;
  updated_at: Date;
  /**
   * The user's `action_token_seq` value for this purpose when the token was issued. Only the
   * token holding the latest number can change the password. Absent on tokens from `create()`.
   */
  issue_seq?: number;
}

export interface IMongoAccountSecurityDoc {
  _id?: ObjectId;
  user_id: ObjectId;
  status: string;
  email_verified_at: Date | null;
  updated_at: Date;
}

export type InitMongoOptions = {
  mongoUri: string;
  magicLinkCollectionName?: string;
  userCollectionName: string;
  accountSecurityCollectionName?: string;
  /** Required only when an action-token flow such as `recovery` is enabled. */
  actionTokenCollectionName?: string;
};
