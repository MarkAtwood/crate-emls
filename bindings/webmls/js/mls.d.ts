// Types of the WebMLS polyfill, after Firefox's dom/webidl/MLS.webidl.
// Where Firefox resolves with something other than the IDL says, these
// types follow Firefox (see README.md).

/** The kinds of bytes the API passes around (`MLSObjectType`). */
export type MLSObjectType =
  | "group-epoch"
  | "group-identifier"
  | "group-info"
  | "client-identifier"
  | "credential-basic"
  | "key-package"
  | "proposal"
  | "commit-output"
  | "commit-processed"
  | "welcome"
  | "exporter-output"
  | "exporter-label"
  | "exporter-context"
  | "application-message-ciphertext"
  | "application-message-plaintext";

/** Bytes tagged with what they are. */
export interface MLSBytes {
  type: MLSObjectType;
  content: Uint8Array;
}

export type MLSClientId = MLSBytes;
export type MLSGroupId = MLSBytes;
export type MLSGroupEpoch = MLSBytes;
export type MLSCredential = MLSBytes;
export type MLSKeyPackage = MLSBytes;
export type MLSProposal = MLSBytes;
export type MLSBytesOrUint8Array = MLSBytes | Uint8Array;
export type MLSBytesOrUint8ArrayOrUTF8String = MLSBytes | Uint8Array | string;

/** A member: its client identifier and encoded credential. */
export interface MLSGroupMember {
  clientId: Uint8Array;
  credential: Uint8Array;
}

/** A group's epoch (eight bytes, little-endian) and members. */
export interface MLSGroupDetails {
  type: "group-info";
  groupId: Uint8Array;
  groupEpoch: Uint8Array;
  members: MLSGroupMember[];
}

/** A commit to send, and the Welcome for the members it adds. */
export interface MLSCommitOutput {
  type: "commit-output";
  groupId: Uint8Array;
  commit: Uint8Array;
  welcome?: Uint8Array;
  /** Never set by this polyfill, nor by Firefox's exposed operations. */
  groupInfo?: Uint8Array;
  /** Never set by this polyfill, nor by Firefox's exposed operations. */
  ratchetTree?: Uint8Array;
  /** Never set by this polyfill, nor by Firefox's exposed operations. */
  clientId?: Uint8Array;
}

/** An exported secret with what it was exported from. */
export interface MLSExporterOutput {
  type: "exporter-output";
  groupId: Uint8Array;
  groupEpoch: Uint8Array;
  label: Uint8Array;
  context: Uint8Array;
  secret: Uint8Array;
}

/**
 * What receiving a message produced: application data
 * (`application-message-plaintext`, `content`), a processed commit
 * (`commit-processed`, `groupEpoch`; `ff…ff` if it removed the client),
 * or this client's commit of a received proposal (`commit-output`,
 * `commitOutput`).
 */
export interface MLSReceived {
  type: "application-message-plaintext" | "commit-processed" | "commit-output";
  groupId: Uint8Array;
  groupEpoch?: Uint8Array;
  content?: Uint8Array;
  commitOutput?: MLSCommitOutput;
}

/** The origin's MLS state. Every `MLS` of a page shares it. */
export class MLS {
  constructor();
  deleteState(): Promise<void>;
  generateIdentity(): Promise<MLSClientId>;
  generateCredential(credentialContent: MLSBytesOrUint8ArrayOrUTF8String): Promise<MLSCredential>;
  generateKeyPackage(clientId: MLSBytesOrUint8Array, credential: MLSBytesOrUint8Array): Promise<MLSKeyPackage>;
  groupCreate(clientId: MLSBytesOrUint8Array, credential: MLSBytesOrUint8Array): Promise<MLSGroupView>;
  /** Rejects, as Firefox does, if the client holds no such group. */
  groupGet(groupId: MLSBytesOrUint8Array, clientId: MLSBytesOrUint8Array): Promise<MLSGroupView>;
  groupJoin(clientId: MLSBytesOrUint8Array, welcome: MLSBytesOrUint8Array): Promise<MLSGroupView>;
  getGroupIdFromMessage(message: MLSBytesOrUint8Array): Promise<MLSGroupId>;
  getGroupEpochFromMessage(message: MLSBytesOrUint8Array): Promise<MLSGroupEpoch>;
}

/** One client's view of a group. Not constructible by the page. */
export class MLSGroupView {
  private constructor();
  readonly groupId: Uint8Array;
  readonly clientId: Uint8Array;
  deleteState(): Promise<void>;
  add(keyPackage: MLSBytesOrUint8Array): Promise<MLSCommitOutput>;
  proposeAdd(keyPackage: MLSBytesOrUint8Array): Promise<MLSProposal>;
  remove(remClientId: MLSBytesOrUint8Array): Promise<MLSCommitOutput>;
  proposeRemove(remClientId: MLSBytesOrUint8Array): Promise<MLSProposal>;
  close(): Promise<MLSCommitOutput>;
  details(): Promise<MLSGroupDetails>;
  send(message: MLSBytesOrUint8ArrayOrUTF8String): Promise<MLSBytes>;
  receive(message: MLSBytesOrUint8Array): Promise<MLSReceived>;
  /** Resolves with a boolean, as Firefox does (the IDL says MLSReceived). */
  hasPendingProposals(): Promise<boolean>;
  /** Resolves with true, as Firefox does (the IDL says MLSReceived). */
  clearPendingProposals(): Promise<boolean>;
  /** Resolves with a boolean, as Firefox does (the IDL says MLSReceived). */
  hasPendingCommit(): Promise<boolean>;
  /** Resolves with true, as Firefox does (the IDL says MLSReceived). */
  clearPendingCommit(): Promise<boolean>;
  applyPendingCommit(): Promise<MLSReceived>;
  exportSecret(
    label: MLSBytesOrUint8ArrayOrUTF8String,
    context: MLSBytesOrUint8Array,
    length: number,
  ): Promise<MLSExporterOutput>;
}

/** Stores the origin's records: binary keys and values. */
export interface Backend {
  /** Resolves with every stored [key, value]; the polyfill wipes the values once read. */
  load(): Promise<Array<[Uint8Array, Uint8Array]>>;
  /**
   * Stores the writes as one transaction; an undefined value deletes the
   * key. Resolves with the backend's new version, and only once the
   * writes would survive a crash: the polyfill shows the operation's
   * result then. The polyfill wipes the value arrays once this settles, so
   * a backend stores copies.
   */
  apply(writes: Array<[Uint8Array, Uint8Array | undefined]>): Promise<unknown>;
  /**
   * Resolves with the backend's version, which changes (compared with
   * ===) whenever any page applies writes. Without it, the polyfill
   * reloads every record before each operation.
   */
  version?(): Promise<unknown>;
  /**
   * Whether no other page sees the records, so that operations need no
   * Web Lock. Without Web Locks, a backend that is not local is refused.
   */
  local?: boolean;
}

export interface Options {
  /** Where the state goes; IndexedDB by default, memory where there is none. */
  backend?: Backend;
  /** The wasm module or its bytes or URL; next to the glue by default. */
  wasm?: BufferSource | WebAssembly.Module | URL | string | Response;
}

/** Chooses the backend and wasm source; call before the first operation. */
export function configure(options?: Options): void;
/** Installs MLS and MLSGroupView globally unless the browser has its own. */
export function install(): boolean;
/** A backend keeping the records in memory. */
export function memoryBackend(): Backend;
/** A backend over IndexedDB, in the database `name` ("emls-webmls" by default). */
export function indexedDBBackend(name?: string): Backend;
