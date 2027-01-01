/**
 * @gatecontrol/client-core — Public API
 *
 * Shared business logic for all GateControl Windows Clients.
 * Import from this module to get services, utils, IPC handlers, and lifecycle helpers.
 */

'use strict';

// ── Services ────────────────────────────────────────────────
const WireGuardService = require('./services/wireguard-native');
const TunnelControl = require('./services/tunnel-control');
const ApiClient = require('./services/api-client');
const KillSwitch = require('./services/killswitch');
const KillSwitchControl = require('./services/killswitch-control');
const editions = require('./services/editions');
const RdpAllow = require('./services/rdp-allow');
const { remoteDesktopControl } = require('./services/remote-desktop-control');
const RemoteHost = require('./services/remote-host');
const RemoteHostApi = require('./services/remote-host-api');
const RemoteTerm = require('./services/remote-term');
// … and the files of these sessions; those of this PC with the rights of the person signed in
const RemoteFiles = require('./services/remote-files');
const UserFiles = require('./services/user-files');
const RdpSessionFirewall = require('./services/rdp-session-firewall');
// Fernzugriff stage 7: "Bildschirm teilen" (capture, sender of gc-screen.v1, SendInput)
const ScreenCapture = require('./services/screen-capture');
const ScreenShare = require('./services/screen-share');
const ScreenInput = require('./services/screen-input');
const WindowsRdpInfo = require('./services/windows-rdp-info');
const ConnectionMonitor = require('./services/connection-monitor');
const Updater = require('./services/updater');
const UpdateControl = require('./services/update-control');
const DnsPolicy = require('./services/dns-policy');
const ClientPolicyService = require('./services/client-policy');
const PushClient = require('./services/push-client');
const NotificationCenter = require('./services/notification-center');
const PushControl = require('./services/push-control');
const MessengerService = require('./services/messenger');
const MessengerApi = require('./services/messenger-api');
const MessengerOutbox = require('./services/messenger-outbox');
const ChatNotifier = require('./services/chat-notifier');
const MapService = require('./services/map-service');
const SchoolService = require('./services/school');
const FamilieService = require('./services/familie');
const DnsProtectService = require('./services/dns-protect');
const QuickActionsService = require('./services/quick-actions');
const PrintService = require('./services/print');
const CamerasService = require('./services/cameras');
const GateDropService = require('./services/gatedrop');
const GateDropApi = require('./services/gatedrop-api');
const GateDropListener = require('./services/gatedrop-listener');
const GateDropFirewall = require('./system/gatedrop-firewall'); // until both apps use createSystem
const DriveService = require('./services/drive');
const DriveVaultViews = require('./services/drive-vault-view');
const DriveApi = require('./services/drive-api');
const DriveStreamService = require('./services/drive-stream');
const DriveSync = require('./services/drive-sync');
// Medien (Stufe 4e): Jellyfin and the NAS shares (SMB through Windows, WebDAV), the gcmedia: stream
const MediaService = require('./services/media');
const MediaStore = require('./services/media-store');
const MediaStreamService = require('./services/media-stream');
// What needs administrator rights, behind one interface (src/system)
const { createSystem } = require('./system');
const dnsRules = require('./utils/dns-rules');
// Medien-Plugin (W1): the sources from the server (plugin gatecontrol-medien, app API v1), the network rule
const MediaServerSources = require('./services/media-server-sources');
const MediaCastReceiver = require('./services/media-cast');
const mediaCastUtil = require('./utils/media-cast');
const mediaServerUtil = require('./utils/media-server');
const MailService = require('./services/mail');
const MailApi = require('./services/mail-api');
const NotesService = require('./services/notes');
const NotesApi = require('./services/notes-api');
const { PlacesService } = require('./services/places');
const { AppSignin, SigninError } = require('./services/app-signin');
const { startLoopbackListener } = require('./services/signin-loopback');

// ── Utils ───────────────────────────────────────────────────
const validation = require('./utils/validation');
const { getMachineFingerprint } = require('./utils/machine-id');
const { createLogger } = require('./utils/logger');
const { createStores } = require('./utils/store');
const notifySchema = require('./utils/notify-schema');
const { checkPushPath, isTunnelOnly } = require('./utils/push-path');
const { notifyMenuItems } = require('./utils/notify-menu');
const { SseParser } = require('./utils/sse-parser');
const E2EEHandler = require('./utils/e2ee');
const enrollment = require('./utils/enrollment');
const appSigninUtil = require('./utils/app-signin');
const { isSafeExternalUrl, openExternalSafely } = require('./utils/external-url');
const { revealItem, explorerShell } = require('./utils/reveal');
const { runAs } = require('./utils/session-user');
const userFolders = require('./utils/user-folders');
const windowGuard = require('./utils/window-guard');
const autostartTask = require('./utils/autostart-task');
const windowsPaths = require('./utils/windows-paths');
const { guardIpc } = require('./ipc/sender');
const { reconnectDelay, shouldOpenPortal, connectSteps, waitForHandshake } = require('./utils/tunnel-logic');
const { networkAddresses } = require('./utils/network-addresses');
const { createPortalOpener, resolvePortalUrl, portalNext } = require('./utils/portal');
const { loadUpdatePublicKey, updatePublicKeyPaths } = require('./utils/update-public-key');
const { renderTrayIcon, createTrayIcon, formatBytesShort } = require('./utils/tray-icon');
const { updateMenuItems, mandatoryNotice, updateToast } = require('./utils/update-notice');
const { createUpdateInstaller, installErrorText } = require('./utils/update-install');
const afterUpdate = require('./utils/after-update');
const clientPolicy = require('./utils/client-policy');
const messengerUtil = require('./utils/messenger');
const foreignFile = require('./utils/foreign-file');
const schoolUtil = require('./utils/school');
const familieUtil = require('./utils/familie');
const dnsProtectUtil = require('./utils/dns-protect');
const quickActionsUtil = require('./utils/quick-actions');
const printUtil = require('./utils/print');
const camerasUtil = require('./utils/cameras');
const notifyRoutes = require('./utils/notify-routes');
const gatedropUtil = require('./utils/gatedrop');
const gatedropShell = require('./utils/gatedrop-shell');
const vaultUtil = require('./utils/vault');
const driveUtil = require('./utils/drive');
const driveSyncUtil = require('./utils/drive-sync');
const mailUtil = require('./utils/mail');
const notesUtil = require('./utils/notes');
const placesUtil = require('./utils/places');
const scanUtil = require('./utils/scan');

// ── Shared validators ───────────────────────────────────────
const { validateWgConfig } = require('@callmetechie/gatecontrol-config-hash');

// ── Support bundle ──────────────────────────────────────────
const { collectSupportBundle } = require('./support/collector');
const { createSupportBundleSender } = require('./support/sender');
const supportRedact = require('./support/redact');

// ── i18n ──────────────────────────────────────────────────
const i18n = require('./i18n');

// ── IPC ─────────────────────────────────────────────────────
const { registerBaseHandlers, applyPolicyToStore } = require('./ipc/base-handlers');

// ── Lifecycle ───────────────────────────────────────────────
const { setupAppLifecycle } = require('./lifecycle/app-events');
const { recoverKillSwitch } = require('./lifecycle/killswitch-startup');
const { createConnectionFlow, inOrder } = require('./lifecycle/connection-flow');
const { createAutoConnect } = require('./lifecycle/auto-connect');

// ── Preload ─────────────────────────────────────────────────
const { createBridgeApi, createSubscriber, createMediaBridge } = require('./preload/bridge');

module.exports = {
  // Services
  WireGuardService,
  TunnelControl,
  ApiClient,
  KillSwitch,
  KillSwitchControl,
  editions,
  RdpAllow,
  remoteDesktopControl,
  RemoteHost,
  RemoteHostApi,
  RemoteTerm,
  RemoteFiles,
  UserFiles,
  RdpSessionFirewall,
  ScreenCapture,
  ScreenShare,
  ScreenInput,
  WindowsRdpInfo,
  ConnectionMonitor,
  Updater,
  UpdateControl,
  DnsPolicy,
  ClientPolicyService,
  PushClient,
  NotificationCenter,
  PushControl,
  MessengerService,
  MessengerApi,
  MessengerOutbox,
  ChatNotifier,
  MapService,
  SchoolService,
  FamilieService,
  DnsProtectService,
  QuickActionsService,
  PrintService,
  CamerasService,
  GateDropService,
  GateDropApi,
  GateDropListener,
  GateDropFirewall,
  DriveService,
  DriveStreamService,
  // Drive plugin 1.22: the viewer of vault files (SCHEME 'gcvault', SCHEME_PRIVILEGES for registerSchemesAsPrivileged)
  DriveVaultViews,
  DriveApi,
  DriveSync,
  // Medien (Stufe 4e): MediaService (its .stream is the gcmedia: handler: SCHEME, SCHEME_PRIVILEGES), MediaStore
  MediaService,
  MediaStore,
  MediaStreamService,
  createSystem,
  dnsRules,
  MediaServerSources,
  mediaServerUtil,
  // "Auf TV/PC abspielen": this PC as the receiver of a cast from the phone (plugin Medien, cast contract v1)
  MediaCastReceiver,
  mediaCastUtil,
  MailService,
  MailApi,
  // Notizen & Aufgaben (plugin gatecontrol-notizen 1.0.0)
  NotesService,
  NotesApi,
  // „Mein Profil › Meine Orte“ (GateControl 1.299.0)
  PlacesService,
  AppSignin,
  SigninError,
  startLoopbackListener,

  // Utils
  validation,
  validateWgConfig,
  getMachineFingerprint,
  createLogger,
  createStores,
  notificationsSchema: notifySchema.notificationsSchema,
  NOTIFICATION_DEFAULTS: notifySchema.NOTIFICATION_DEFAULTS,
  NOTIFICATION_WRITABLE_KEYS: notifySchema.NOTIFICATION_WRITABLE_KEYS,
  readNotificationSettings: notifySchema.readNotificationSettings,
  checkPushPath,
  isTunnelOnly,
  notifyMenuItems,
  SseParser,
  E2EEHandler,
  enrollment,
  appSigninUtil,
  isSafeExternalUrl,
  openExternalSafely,
  // files that come from others: types that are not opened, the mark „from the internet“, hidden characters in names
  foreignFile,
  revealItem,
  explorerShell,
  runAs,
  // the folders of the person signed in (also when the app runs as another Windows user): userPath('downloads') …
  userFolders,
  userPath: userFolders.userPath,
  dialogPath: userFolders.dialogPath,
  windowGuard,
  installWindowGuard: windowGuard.installWindowGuard,
  autostartTask,
  windowsPaths,
  guardIpc,
  reconnectDelay,
  shouldOpenPortal,
  connectSteps,
  waitForHandshake,
  networkAddresses,
  createPortalOpener,
  resolvePortalUrl,
  portalNext,
  loadUpdatePublicKey,
  updatePublicKeyPaths,
  renderTrayIcon,
  createTrayIcon,
  formatBytesShort,
  updateMenuItems,
  mandatoryNotice,
  updateToast,
  createUpdateInstaller,
  installErrorText,
  afterUpdate,
  clientPolicy,
  messengerUtil,
  schoolUtil,
  familieUtil,
  dnsProtectUtil,
  quickActionsUtil,
  printUtil,
  camerasUtil,
  notifyRoutes,
  gatedropUtil,
  gatedropShell,
  vaultUtil,
  driveUtil,
  driveSyncUtil,
  mailUtil,
  notesUtil,
  placesUtil,
  scanUtil,

  // Support bundle
  collectSupportBundle,
  createSupportBundleSender,
  supportRedact,

  // IPC
  registerBaseHandlers,
  applyPolicyToStore,

  // Lifecycle
  setupAppLifecycle,
  recoverKillSwitch,
  createConnectionFlow,
  createAutoConnect,
  inOrder,

  // Preload
  createBridgeApi,
  createSubscriber,
  createMediaBridge,

  // i18n
  i18n,
};

// Vault loads libsodium (WASM): only when used, not in every process that requires the core (renderer preloads).
Object.defineProperties(module.exports, {
  VaultService: { enumerable: true, get: () => require('./services/vault') },
  vaultCrypto: { enumerable: true, get: () => require('./utils/vault-crypto') },
  // Wi-Fi networks nearby (Windows Native Wifi API via koffi, loaded on the first scan)
  wifiScan: { enumerable: true, get: () => require('./services/wifi-scan') },
  // 2FA keys from QR codes (screen / clipboard / image file; jsQR in a worker thread)
  totpQr: { enumerable: true, get: () => require('./services/totp-qr') },
  totpQrUtil: { enumerable: true, get: () => require('./utils/totp-qr') },
  // Windows Hello for Vault's unlock (WinRT KeyCredentialManager via koffi, loaded on the first call):
  // new VaultService({ …, hello: windowsHello.createWindowsHello({ log }) });
  // Drive 1.11 vault lock: new DriveService({ …, consent: windowsHello.createConsentVerifier({ log }) })
  windowsHello: { enumerable: true, get: () => require('./services/windows-hello') },
  // Drive 1.14 searchable PDFs of scans: the text recognition of Windows (WinRT Windows.Media.Ocr via koffi):
  // new DriveService({ …, ocr: windowsOcr.createWindowsOcr({ log }) })
  windowsOcr: { enumerable: true, get: () => require('./services/windows-ocr') },
});
