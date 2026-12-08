// Port of WinSCP source/forms/Glyphs.cpp (which icon each action has) and
// LoadDialogImage of source/windows/GUITools.cpp, with the icons taken from
// the desktop icon theme (or drawn by NixSCP: Glyphs.cpp)
#include "gui/Icons.h"
#include "gui/Glyphs.h"

#include <QApplication>
#include <QCoreApplication>
#include <QDir>
#include <QDirIterator>
#include <QFile>
#include <QFileInfo>
#include <QHash>
#include <QIconEngine>
#include <QPalette>
#include <QPainter>
#include <QPainterPath>
#include <QRegularExpression>
#include <QSet>
#include <QSettings>
#include <QStandardPaths>
#include <QStyle>
#include <QTimer>

#include <algorithm>
#include <cstddef>

namespace
{


struct ActionIcon
{
  const char * Action;
  const char * Icon;
};

// WinSCP action (NonVisual.dfm) -> icon name (WinSCP's glyph list)
const ActionIcon ActionIcons[] =
{
// BEGIN GENERATED ACTION TABLE
  { "AboutAction", "about" }, // About...
  { "CheckForUpdatesAction", "check-updates" }, // Check for Updates
  { "ClearSelectionAction", "clear-selection" }, // Clear Selection
  { "CloseApplicationAction2", "quit" }, // Quit
  { "CloseTabAction", "close-tab" }, // Close Tab
  { "CompareDirectoriesAction2", "compare" }, // Compare Directories
  { "ConsoleAction", "console" }, // Open Terminal
  { "CurrentAddEditLinkAction", "link" }, // Edit Link...
  { "CurrentAddEditLinkContextAction", "link" }, // Edit Link...
  { "CurrentCopyToClipboardAction2", "copy" }, // Copy to Clipboard
  { "CurrentCopyToClipboardFocusedAction2", "copy" }, // Copy to Clipboard
  { "CurrentCreateDirAction", "new-folder" }, // Create Directory...
  { "CurrentDeleteAction", "delete" }, // Delete
  { "CurrentDeleteAlternativeAction", "delete" }, // Delete
  { "CurrentDeleteFocusedAction", "delete" }, // Delete
  { "CurrentEditAction", "edit" }, // Edit
  { "CurrentEditFocusedAction", "edit" }, // Edit
  { "CurrentOpenAction", "open" }, // Open
  { "CurrentPropertiesAction", "properties" }, // Properties
  { "CurrentPropertiesFocusedAction", "properties" }, // Properties
  { "CurrentRenameAction", "rename" }, // Rename
  { "CurrentSortAscendingAction", "sort-toggle" }, // Ascending
  { "CurrentSortByChangedAction2", "sort-changed" }, // By Date modified
  { "CurrentSortByExtAction", "sort-ext" }, // By Extension
  { "CurrentSortByGroupAction", "sort-group" }, // By Group
  { "CurrentSortByNameAction", "sort-name" }, // By Name
  { "CurrentSortByOwnerAction", "sort-owner" }, // By Owner
  { "CurrentSortByRightsAction", "sort-rights" }, // By Permissions/Attributes
  { "CurrentSortBySizeAction", "sort-size" }, // By Size
  { "CurrentSortByTypeAction2", "sort-type" }, // By Type
  { "CustomCommandsCustomizeAction", "preferences" }, // Customize...
  { "CustomCommandsEnterAction", "command" }, // Enter...
  { "CustomCommandsEnterFocusedAction", "command" }, // Enter...
  { "DisconnectSessionAction", "disconnect" }, // Disconnect Session
  { "DuplicateTabAction", "duplicate-session" }, // Duplicate Tab
  { "EditorListCustomizeAction", "preferences" }, // Configure...
  { "FileSystemInfoAction", "server-info" }, // Server/Protocol Information
  { "FullSynchronizeAction2", "synchronize" }, // Synchronize...
  { "GoToTreeAction", "tree" }, // Go to Tree
  { "HomepageAction", "homepage" }, // Product Homepage
  { "InvertSelectionAction", "invert-selection" }, // Invert Selection
  { "LocalAddBookmarkAction2", "bookmark" }, // Add Path to Bookmarks
  { "LocalAddEditLinkAction3", "link" }, // Shortcut...
  { "LocalBackAction", "back" }, // Back
  { "LocalChangePathAction2", "change-path-local" }, // Change Drive
  { "LocalCopyAction", "upload" }, // Upload...
  { "LocalCopyFocusedAction", "upload" }, // Upload...
  { "LocalCopyFocusedNonQueueAction", "upload" }, // Upload...
  { "LocalCopyFocusedQueueAction", "upload-queue" }, // Upload in Background...
  { "LocalCopyNonQueueAction", "upload" }, // Upload...
  { "LocalCopyQueueAction", "upload-queue" }, // Upload in Background...
  { "LocalCreateDirAction3", "new-folder" }, // Directory...
  { "LocalDeleteAction2", "delete" }, // Delete
  { "LocalEditAction2", "edit" }, // Edit
  { "LocalExploreDirectoryAction", "explore" }, // Explore Directory
  { "LocalFilterAction", "filter" }, // Filter...
  { "LocalForwardAction", "forward" }, // Forward
  { "LocalHomeDirAction", "home-dir" }, // Home Directory
  { "LocalLocalCopyAction", "duplicate" }, // Copy...
  { "LocalLocalCopyFocusedAction", "duplicate" }, // Copy...
  { "LocalLocalMoveAction", "move" }, // Move...
  { "LocalLocalMoveFocusedAction", "move" }, // Move...
  { "LocalMoveAction", "upload-move" }, // Upload and Delete...
  { "LocalMoveFocusedAction", "upload-move" }, // Upload and Delete...
  { "LocalNewFileAction", "new-file" }, // File...
  { "LocalOpenDirAction", "open-dir" }, // Open Directory/Bookmark...
  { "LocalOtherCopyAction", "duplicate-r-to-l" }, // Copy...
  { "LocalOtherMoveAction", "move-r-to-l" }, // Move...
  { "LocalParentDirAction", "parent-dir" }, // Parent Directory
  { "LocalPropertiesAction2", "properties" }, // Properties
  { "LocalRefreshAction", "refresh" }, // Refresh
  { "LocalRenameAction2", "rename" }, // Rename
  { "LocalReportAction", "view-details" }, // Details
  { "LocalRootDirAction", "root-dir-local" }, // Root Directory
  { "LocalSelectAction2", "select" }, // Select Files...
  { "LocalSelectAllAction2", "select-all" }, // Select All
  { "LocalSortAscendingAction2", "sort-toggle" }, // Ascending
  { "LocalSortByAttrAction2", "sort-rights" }, // By Attributes
  { "LocalSortByChangedAction3", "sort-changed" }, // By Date modified
  { "LocalSortByExtAction2", "sort-ext" }, // By Extension
  { "LocalSortByNameAction2", "sort-name" }, // By Name
  { "LocalSortBySizeAction2", "sort-size" }, // By Size
  { "LocalSortByTypeAction2", "sort-type" }, // By Type
  { "LocalTreeAction", "tree" }, // Tree
  { "LocalUnselectAction2", "unselect" }, // Unselect Files...
  { "NewDirAction", "new-folder" }, // Directory...
  { "NewFileAction", "new-file" }, // File...
  { "NewLinkAction", "link" }, // Link...
  { "NewLocalTabAction", "new-local-tab" }, // Local Tab
  { "NewRemoteTabAction", "new-session" }, // Remote Tab
  { "NewTabAction", "new-session" }, // New Tab (set at run time)
  { "OpenedTabsAction", "opened-tabs" }, // Opened Tabs
  { "PasteAction3", "paste" }, // Paste from Clipboard
  { "PreferencesAction", "preferences" }, // Preferences...
  { "PresetsPreferencesAction", "preferences" }, // Configure...
  { "PuttyAction", "putty" }, // Open in PuTTY
  { "QueueCycleOnceEmptyAction", "queue-idle-once-empty" }, // Once Empty
  { "QueueDeleteAllAction", "queue-delete-all" }, // Cancel All
  { "QueueDeleteAllDoneAction", "queue-delete-all-done" }, // Delete All Completed
  { "QueueDisconnectOnceEmptyAction2", "queue-disconnect-once-empty" }, // Disconnect Session
  { "QueueEnableAction", "queue-enable" }, // Process Queue
  { "QueueGoToAction", "queue" }, // Go To
  { "QueueIdleOnceEmptyAction", "queue-idle-once-empty" }, // Stay Idle
  { "QueueItemDeleteAction", "queue-delete" }, // Cancel
  { "QueueItemDownAction", "queue-down" }, // Move Down
  { "QueueItemErrorAction", "queue-error" }, // Show Error
  { "QueueItemExecuteAction", "queue-execute" }, // Execute Now
  { "QueueItemPauseAction", "queue-pause" }, // Suspend
  { "QueueItemPromptAction", "queue-prompt" }, // Show Prompt
  { "QueueItemQueryAction", "queue-query" }, // Show Query
  { "QueueItemResumeAction", "queue-execute" }, // Resume
  { "QueueItemUpAction", "queue-up" }, // Move Up
  { "QueuePauseAllAction", "queue-pause-all" }, // Suspend All
  { "QueuePreferencesAction", "preferences" }, // Customize...
  { "QueueResumeAllAction", "queue-resume-all" }, // Resume All
  { "QueueShutDownOnceEmptyAction2", "queue-shutdown-once-empty" }, // Shut Down Computer
  { "QueueSuspendOnceEmptyAction2", "queue-suspend-once-empty" }, // Sleep Computer
  { "QueueToggleShowAction", "queue" }, // Queue
  { "RemoteAddBookmarkAction2", "bookmark" }, // Add Path to Bookmarks
  { "RemoteAddEditLinkAction3", "link" }, // Link...
  { "RemoteBackAction", "back" }, // Back
  { "RemoteChangePathAction2", "change-path-remote" }, // Change Directory
  { "RemoteCopyAction", "download" }, // Download...
  { "RemoteCopyFocusedAction", "download" }, // Download...
  { "RemoteCopyFocusedNonQueueAction", "download" }, // Download...
  { "RemoteCopyFocusedQueueAction", "download-queue" }, // Download in Background...
  { "RemoteCopyNonQueueAction", "download" }, // Download...
  { "RemoteCopyQueueAction", "download-queue" }, // Download in Background...
  { "RemoteCopyToAction", "duplicate" }, // Duplicate...
  { "RemoteCopyToFocusedAction", "duplicate" }, // Duplicate...
  { "RemoteCreateDirAction3", "new-folder" }, // Directory...
  { "RemoteCycleStyleAction", "view-details" }, // View (set at run time)
  { "RemoteDeleteAction2", "delete" }, // Delete
  { "RemoteEditAction2", "edit" }, // Edit
  { "RemoteExploreDirectoryAction", "explore" }, // Explore Directory
  { "RemoteFilterAction", "filter" }, // Filter...
  { "RemoteFindFilesAction2", "find-files" }, // Find Files...
  { "RemoteForwardAction", "forward" }, // Forward
  { "RemoteHomeDirAction", "home-dir" }, // Home Directory
  { "RemoteIconAction", "view-large-icons" }, // Large Icons
  { "RemoteListAction", "view-list" }, // List
  { "RemoteMoveAction", "download-move" }, // Download and Delete...
  { "RemoteMoveFocusedAction", "download-move" }, // Download and Delete...
  { "RemoteMoveToAction", "move" }, // Move To...
  { "RemoteMoveToFocusedAction", "move" }, // Move To...
  { "RemoteNewFileAction", "new-file" }, // File...
  { "RemoteOpenDirAction", "open-dir" }, // Open Directory/Bookmark...
  { "RemoteParentDirAction", "parent-dir" }, // Parent Directory
  { "RemotePropertiesAction2", "properties" }, // Properties
  { "RemoteRefreshAction", "refresh" }, // Refresh
  { "RemoteRenameAction2", "rename" }, // Rename
  { "RemoteReportAction", "view-details" }, // Details
  { "RemoteRootDirAction", "root-dir" }, // Root Directory
  { "RemoteSelectAction2", "select" }, // Select Files...
  { "RemoteSelectAllAction2", "select-all" }, // Select All
  { "RemoteSmallIconAction", "view-small-icons" }, // Small Icons
  { "RemoteSortAscendingAction2", "sort-toggle" }, // Ascending
  { "RemoteSortByChangedAction3", "sort-changed" }, // By Date modified
  { "RemoteSortByExtAction2", "sort-ext" }, // By Extension
  { "RemoteSortByGroupAction2", "sort-group" }, // By Group
  { "RemoteSortByNameAction2", "sort-name" }, // By Name
  { "RemoteSortByOwnerAction2", "sort-owner" }, // By Owner
  { "RemoteSortByRightsAction2", "sort-rights" }, // By Permissions/Attributes
  { "RemoteSortBySizeAction2", "sort-size" }, // By Size
  { "RemoteSortByTypeAction2", "sort-type" }, // By Type
  { "RemoteTreeAction", "tree" }, // Tree
  { "RemoteUnselectAction2", "unselect" }, // Unselect Files...
  { "RestoreSelectionAction", "restore-selection" }, // Restore Selection
  { "SaveCurrentSessionAction2", "save-session" }, // Save Session as Site...
  { "SaveWorkspaceAction", "save-workspace" }, // Save Workspace...
  { "SavedSessionsAction2", "sites" }, // Sites
  { "SelectAction", "select" }, // Select Files...
  { "SelectAllAction", "select-all" }, // Select All
  { "ShowHideLocalAttrColumnAction2", "column-rights" }, // Attributes
  { "ShowHideLocalChangedColumnAction3", "column-changed" }, // Date modified
  { "ShowHideLocalExtColumnAction2", "column-ext" }, // Extension
  { "ShowHideLocalNameColumnAction2", "column-name" }, // Name
  { "ShowHideLocalSizeColumnAction2", "column-size" }, // Size
  { "ShowHideLocalTypeColumnAction2", "column-type" }, // Type
  { "ShowHideRemoteChangedColumnAction3", "column-changed" }, // Date modified
  { "ShowHideRemoteExtColumnAction2", "column-ext" }, // Extension
  { "ShowHideRemoteGroupColumnAction2", "column-group" }, // Group
  { "ShowHideRemoteLinkTargetColumnAction2", "column-link-target" }, // Link Target
  { "ShowHideRemoteNameColumnAction2", "column-name" }, // Name
  { "ShowHideRemoteOwnerColumnAction2", "column-owner" }, // Owner
  { "ShowHideRemoteRightsColumnAction2", "column-rights" }, // Permissions
  { "ShowHideRemoteSizeColumnAction2", "column-size" }, // Size
  { "ShowHideRemoteTypeColumnAction2", "column-type" }, // Type
  { "SortColumnAscendingAction", "sort-ascending" }, // Sort Ascending
  { "SortColumnDescendingAction", "sort-descending" }, // Sort Descending
  { "SynchronizeAction", "keep-up-to-date" }, // Keep Remote Directory up to Date...
  { "SynchronizeBrowsingAction2", "synchronize-browsing" }, // Synchronize Browsing
  { "TableOfContentsAction", "help" }, // Contents
  { "TipsAction", "tips" }, // Show Tips
  { "UnselectAction", "unselect" }, // Unselect Files...
  { "UpdatesPreferencesAction", "preferences" }, // Configure...
  { "WorkspacesAction", "workspaces" }, // Workspaces
  // END GENERATED ACTION TABLE
};

struct FallbackIcon
{
  const char * Icon;
  // Freedesktop icon names, space separated, best match first: Icon Naming
  // Specification names plus common names of Breeze, Adwaita and Yaru
  const char * Theme;
  QStyle::StandardPixmap Pixmap;  // last resort; QStyle::SP_CustomBase = none
};

// Every icon name of the table above, by freedesktop names.
// Covers every name of Icons.h except "session-tab-color-mask" (a mask used to
// paint the site color, no theme equivalent). Breeze has most of the names;
// Adwaita and Yaru have many actions only as -symbolic icons (see ThemeIcon).
const FallbackIcon FallbackIcons[] =
{
  { "about", "help-about dialog-information", QStyle::SP_MessageBoxInformation },
  { "back", "go-previous", QStyle::SP_ArrowBack },
  { "bookmark", "bookmark-new bookmark-add user-bookmarks", QStyle::SP_CustomBase },
  { "change-path-local", "drive-harddisk folder-open", QStyle::SP_DriveHDIcon },
  { "change-path-remote", "folder-remote folder-open", QStyle::SP_DirOpenIcon },
  { "check-updates", "system-software-update software-update-available update-manager", QStyle::SP_BrowserReload },
  { "check-updates-disabled", "update-none software-update-urgent system-software-update", QStyle::SP_BrowserReload },
  { "check-updates-results", "software-update-available system-software-update", QStyle::SP_BrowserReload },
  { "clear-selection", "edit-select-none edit-clear", QStyle::SP_LineEditClearButton },
  { "close-tab", "tab-close window-close", QStyle::SP_DialogCloseButton },
  { "column-changed", "x-office-calendar office-calendar view-calendar document-open-recent", QStyle::SP_CustomBase },
  { "column-ext", "text-x-generic", QStyle::SP_FileIcon },
  { "column-group", "system-users group avatar-default", QStyle::SP_CustomBase },
  { "column-link-target", "emblem-symbolic-link insert-link", QStyle::SP_FileLinkIcon },
  { "column-name", "insert-text format-text-bold", QStyle::SP_CustomBase },
  { "column-owner", "user-identity avatar-default user-info", QStyle::SP_CustomBase },
  { "column-rights", "dialog-password changes-prevent emblem-readonly system-lock-screen lock", QStyle::SP_CustomBase },
  { "column-size", "drive-harddisk", QStyle::SP_DriveHDIcon },
  { "column-type", "unknown x-office-document text-x-generic", QStyle::SP_FileIcon },
  { "command", "system-run utilities-terminal application-x-executable", QStyle::SP_CommandLink },
  { "compare", "kr_comparedirs view-split-left-right view-dual", QStyle::SP_CustomBase },
  { "console", "utilities-terminal terminal org.gnome.Terminal", QStyle::SP_CustomBase },
  { "copy", "edit-copy", QStyle::SP_CustomBase },
  { "delete", "edit-delete user-trash", QStyle::SP_TrashIcon },
  { "disconnect", "network-disconnect network-offline network-wired-disconnected process-stop", QStyle::SP_DialogCancelButton },
  { "download", "cloud-download document-import folder-download go-down", QStyle::SP_ArrowDown },
  { "download-move", "cloud-download document-import folder-download go-down", QStyle::SP_ArrowDown },
  { "download-queue", "download-later cloud-download document-import folder-download go-down", QStyle::SP_ArrowDown },
  { "duplicate", "edit-duplicate edit-copy", QStyle::SP_CustomBase },
  { "duplicate-r-to-l", "edit-duplicate edit-copy", QStyle::SP_CustomBase },
  { "duplicate-session", "tab-duplicate window-duplicate tab-new window-new", QStyle::SP_CustomBase },
  { "edit", "document-edit accessories-text-editor text-editor", QStyle::SP_FileIcon },
  { "explore", "system-file-manager org.gnome.Nautilus folder-open", QStyle::SP_DirOpenIcon },
  { "filter", "view-filter nautilus-search-filters edit-find", QStyle::SP_CustomBase },
  { "find-files", "edit-find system-search", QStyle::SP_FileDialogContentsView },
  { "forward", "go-next", QStyle::SP_ArrowForward },
  { "help", "help-contents help-browser help-about", QStyle::SP_DialogHelpButton },
  { "home-dir", "go-home user-home", QStyle::SP_DirHomeIcon },
  { "homepage", "internet-web-browser web-browser applications-internet", QStyle::SP_DriveNetIcon },
  { "invert-selection", "edit-select-invert edit-select edit-select-all", QStyle::SP_CustomBase },
  { "keep-up-to-date", "folder-sync emblem-synchronizing view-refresh", QStyle::SP_BrowserReload },
  { "link", "insert-link emblem-symbolic-link", QStyle::SP_FileLinkIcon },
  { "local-browser", "folder", QStyle::SP_DirIcon },
  { "move", "edit-cut go-jump", QStyle::SP_CustomBase },
  { "move-r-to-l", "edit-cut go-jump", QStyle::SP_CustomBase },
  { "new-file", "document-new", QStyle::SP_FileIcon },
  { "new-folder", "folder-new", QStyle::SP_FileDialogNewFolder },
  { "new-local-tab", "tab-new folder", QStyle::SP_DirIcon },
  { "new-session", "network-server tab-new list-add", QStyle::SP_ComputerIcon },
  { "open", "document-open", QStyle::SP_DialogOpenButton },
  { "open-dir", "folder-open document-open-folder", QStyle::SP_DirOpenIcon },
  { "opened-tabs", "view-list-text view-list", QStyle::SP_FileDialogListView },
  { "parent-dir", "go-up", QStyle::SP_FileDialogToParent },
  { "paste", "edit-paste", QStyle::SP_CustomBase },
  { "preferences", "preferences-system configure preferences-other emblem-system", QStyle::SP_CustomBase },
  { "properties", "document-properties", QStyle::SP_FileDialogInfoView },
  { "putty", "utilities-terminal terminal org.gnome.Terminal", QStyle::SP_CustomBase },
  { "queue", "network-transmit-receive mail-send-receive view-list-details", QStyle::SP_CustomBase },
  { "queue-delete", "process-stop dialog-cancel", QStyle::SP_BrowserStop },
  { "queue-delete-all", "process-stop dialog-cancel", QStyle::SP_BrowserStop },
  { "queue-delete-all-done", "edit-clear-list edit-clear-all edit-clear", QStyle::SP_DialogResetButton },
  { "queue-disconnect-once-empty", "network-disconnect network-offline network-wired-disconnected", QStyle::SP_DialogCancelButton },
  { "queue-down", "go-down", QStyle::SP_ArrowDown },
  { "queue-enable", "media-playback-start", QStyle::SP_MediaPlay },
  { "queue-error", "dialog-error", QStyle::SP_MessageBoxCritical },
  { "queue-execute", "media-playback-start", QStyle::SP_MediaPlay },
  { "queue-idle-once-empty", "user-idle media-playback-stop", QStyle::SP_MediaStop },
  { "queue-item-delete", "edit-delete user-trash", QStyle::SP_TrashIcon },
  { "queue-item-download", "cloud-download document-import folder-download go-down", QStyle::SP_ArrowDown },
  { "queue-item-download-move", "cloud-download document-import folder-download go-down", QStyle::SP_ArrowDown },
  { "queue-item-error", "dialog-error", QStyle::SP_MessageBoxCritical },
  { "queue-item-paused", "media-playback-pause", QStyle::SP_MediaPause },
  { "queue-item-prompt", "dialog-question", QStyle::SP_MessageBoxQuestion },
  { "queue-item-query", "dialog-question", QStyle::SP_MessageBoxQuestion },
  { "queue-item-upload", "cloud-upload document-export document-send go-up", QStyle::SP_ArrowUp },
  { "queue-item-upload-move", "cloud-upload document-export document-send go-up", QStyle::SP_ArrowUp },
  { "queue-pause", "media-playback-pause", QStyle::SP_MediaPause },
  { "queue-pause-all", "media-playback-pause", QStyle::SP_MediaPause },
  { "queue-prompt", "dialog-question", QStyle::SP_MessageBoxQuestion },
  { "queue-query", "dialog-question", QStyle::SP_MessageBoxQuestion },
  { "queue-resume-all", "media-playback-start", QStyle::SP_MediaPlay },
  { "queue-shutdown-once-empty", "system-shutdown application-exit", QStyle::SP_CustomBase },
  { "queue-suspend-once-empty", "system-suspend weather-clear-night", QStyle::SP_CustomBase },
  { "queue-up", "go-up", QStyle::SP_ArrowUp },
  { "quit", "application-exit system-log-out window-close", QStyle::SP_DialogCloseButton },
  { "refresh", "view-refresh", QStyle::SP_BrowserReload },
  { "rename", "edit-rename document-edit", QStyle::SP_CustomBase },
  { "restore-selection", "edit-select-original edit-undo", QStyle::SP_CustomBase },
  { "root-dir", "folder-root drive-harddisk", QStyle::SP_DriveHDIcon },
  { "root-dir-local", "folder-root drive-harddisk", QStyle::SP_DriveHDIcon },
  { "save-session", "document-save", QStyle::SP_DialogSaveButton },
  { "save-workspace", "document-save-all document-save", QStyle::SP_DialogSaveButton },
  { "select", "edit-select edit-select-all", QStyle::SP_CustomBase },
  { "select-all", "edit-select-all", QStyle::SP_CustomBase },
  { "server-info", "dialog-information help-about", QStyle::SP_MessageBoxInformation },
  { "session-encrypted", "channel-secure security-high emblem-encrypted-locked lock", QStyle::SP_CustomBase },
  { "session-tab", "network-server", QStyle::SP_ComputerIcon },
  { "sites", "folder-remote network-server", QStyle::SP_DirIcon },
  { "sort-ascending", "view-sort-ascending", QStyle::SP_ArrowUp },
  { "sort-changed", "x-office-calendar office-calendar view-calendar document-open-recent", QStyle::SP_CustomBase },
  { "sort-descending", "view-sort-descending", QStyle::SP_ArrowDown },
  { "sort-ext", "text-x-generic", QStyle::SP_FileIcon },
  { "sort-group", "system-users group avatar-default", QStyle::SP_CustomBase },
  { "sort-name", "sort-name view-sort-ascending-name insert-text format-text-bold", QStyle::SP_CustomBase },
  { "sort-owner", "user-identity avatar-default user-info", QStyle::SP_CustomBase },
  { "sort-rights", "dialog-password changes-prevent emblem-readonly system-lock-screen lock", QStyle::SP_CustomBase },
  { "sort-size", "drive-harddisk", QStyle::SP_DriveHDIcon },
  { "sort-toggle", "view-sort-ascending view-sort", QStyle::SP_ArrowUp },
  { "sort-type", "unknown x-office-document text-x-generic", QStyle::SP_FileIcon },
  { "speed-limit", "kt-speed-limits speedometer power-profile-balanced utilities-system-monitor", QStyle::SP_CustomBase },
  { "synchronize", "dirsync folder-sync emblem-synchronizing view-refresh", QStyle::SP_BrowserReload },
  { "synchronize-browsing", "kr_syncbrowse_on emblem-synchronizing insert-link", QStyle::SP_CustomBase },
  { "tips", "help-hint dialog-information", QStyle::SP_MessageBoxInformation },
  { "tree", "view-list-tree view-sidetree sidebar-show view-sidebar", QStyle::SP_CustomBase },
  { "unselect", "edit-select-none edit-clear", QStyle::SP_LineEditClearButton },
  { "upload", "cloud-upload document-export document-send go-up", QStyle::SP_ArrowUp },
  { "upload-move", "cloud-upload document-export document-send go-up", QStyle::SP_ArrowUp },
  { "upload-queue", "upload-later cloud-upload document-export document-send go-up", QStyle::SP_ArrowUp },
  { "view-details", "view-list-details view-list", QStyle::SP_FileDialogDetailedView },
  { "view-large-icons", "view-list-icons view-grid", QStyle::SP_CustomBase },
  { "view-list", "view-list-text view-list", QStyle::SP_FileDialogListView },
  { "view-small-icons", "view-grid view-list-icons", QStyle::SP_CustomBase },
  { "workspaces", "window-duplicate window-new tab-new", QStyle::SP_CustomBase },
  { "nixscp", "nixscp network-server", QStyle::SP_ComputerIcon },
  { "site", "network-server", QStyle::SP_ComputerIcon },
  { "site-folder", "folder", QStyle::SP_DirIcon },
  { "workspace", "window-duplicate window-new tab-new", QStyle::SP_CustomBase },
};

// LoadDialogImage images by Slug(Name), used only if the WinSCP dialog images are
// not compiled in. "Commander" and "Explorer" (interface previews) have no
// equivalent.
const FallbackIcon FallbackDialogImages[] =
{
  { "error", "dialog-error", QStyle::SP_MessageBoxCritical },
  { "warning", "dialog-warning", QStyle::SP_MessageBoxWarning },
  { "information", "dialog-information", QStyle::SP_MessageBoxInformation },
  { "help-blue", "help-browser help-contents dialog-question", QStyle::SP_MessageBoxQuestion },
  { "bulb-on", "help-hint dialog-information", QStyle::SP_MessageBoxInformation },
  { "open-folder", "folder-open", QStyle::SP_DirOpenIcon },
  { "synchronize-directories", "dirsync folder-sync emblem-synchronizing view-refresh", QStyle::SP_BrowserReload },
  { "keep-remote-directory-up-to-date", "folder-sync emblem-synchronizing view-refresh", QStyle::SP_BrowserReload },
  { "open-console-window", "utilities-terminal terminal org.gnome.Terminal", QStyle::SP_CustomBase },
  { "duplicate-l-to-r", "edit-duplicate edit-copy", QStyle::SP_CustomBase },
  { "move-l-to-r", "edit-cut go-jump", QStyle::SP_CustomBase },
  { "multiple-files", "document-multiple edit-copy", QStyle::SP_FileIcon },
  { "delete-file", "edit-delete user-trash", QStyle::SP_TrashIcon },
  { "download-file", "cloud-download document-import folder-download go-down", QStyle::SP_ArrowDown },
  { "download-file-remove-original", "cloud-download document-import folder-download go-down", QStyle::SP_ArrowDown },
  { "upload-file", "cloud-upload document-export document-send go-up", QStyle::SP_ArrowUp },
  { "upload-file-remove-original", "cloud-upload document-export document-send go-up", QStyle::SP_ArrowUp },
  { "installer", "system-software-install system-software-update", QStyle::SP_CustomBase },
};

QString StripVersion(const QString & ActionName)
{
  QString Result = ActionName;
  while (!Result.isEmpty() && Result.back().isDigit())
  {
    Result.chop(1);
  }
  return Result;
}

// The dialog image names as slugs ("Help Blue" -> "help-blue")
QString Slug(const QString & Name)
{
  static const QRegularExpression NonAlnum(QStringLiteral("[^a-z0-9]+"));
  QString Result = Name.toLower();
  Result.replace(NonAlnum, QStringLiteral("-"));
  while (Result.startsWith(QLatin1Char('-')))
  {
    Result.remove(0, 1);
  }
  while (Result.endsWith(QLatin1Char('-')))
  {
    Result.chop(1);
  }
  return Result;
}

qreal DevicePixelRatio(const QWidget * Widget)
{
  if (Widget != nullptr)
  {
    return Widget->devicePixelRatioF();
  }
  return qApp != nullptr ? qApp->devicePixelRatio() : 1.0;
}

bool HasGuiApplication()
{
  return qobject_cast<QGuiApplication *>(QCoreApplication::instance()) != nullptr;
}

bool IconThemeInstalled(const QStringList & SearchPaths, const QString & Theme)
{
  return std::any_of(SearchPaths.cbegin(), SearchPaths.cend(),
    [&Theme](const QString & Path) { return QFileInfo::exists(Path + QLatin1Char('/') + Theme + QStringLiteral("/index.theme")); });
}

// Without a platform theme (offscreen, bare window managers) Qt has neither an
// icon search path nor a theme name, so QIcon::fromTheme finds nothing. Then use
// the XDG icon directories and the GTK icon theme setting, else a common theme.
void EnsureIconTheme()
{
  static bool Done = false;
  if (Done)
  {
    return;
  }
  Done = true;

  QStringList Paths = QIcon::themeSearchPaths();
  // An icon theme shipped with NixSCP (Windows, portable builds): <program folder>/icons
  QString Bundled = QCoreApplication::applicationDirPath() + QStringLiteral("/icons");
  if (QFileInfo(Bundled).isDir() && !Paths.contains(Bundled))
  {
    Paths.prepend(Bundled);
    QIcon::setThemeSearchPaths(Paths);
  }
  bool HasSystemPath = std::any_of(Paths.cbegin(), Paths.cend(),
    [](const QString & Path) { return !Path.startsWith(QLatin1Char(':')) && QFileInfo(Path).isDir(); });
  if (!HasSystemPath)
  {
    QStringList Dirs { QDir::homePath() + QStringLiteral("/.icons") };
    const QStringList DataDirs = QStandardPaths::standardLocations(QStandardPaths::GenericDataLocation);
    for (const QString & DataDir : DataDirs)
    {
      Dirs.append(DataDir + QStringLiteral("/icons"));
    }
    for (const QString & Dir : Dirs)
    {
      if (!Paths.contains(Dir) && QFileInfo(Dir).isDir())
      {
        Paths.append(Dir);
      }
    }
    QIcon::setThemeSearchPaths(Paths);
  }

  QString Theme = QIcon::themeName();
  if (Theme.isEmpty() || (Theme == QLatin1String("hicolor")))
  {
    QStringList Candidates;
    QString ConfigDir = QStandardPaths::writableLocation(QStandardPaths::GenericConfigLocation);
    for (const char * Gtk : { "gtk-4.0", "gtk-3.0" })
    {
      QSettings GtkSettings(ConfigDir + QLatin1Char('/') + QLatin1String(Gtk) + QStringLiteral("/settings.ini"), QSettings::IniFormat);
      QString Name = GtkSettings.value(QStringLiteral("Settings/gtk-icon-theme-name")).toString().trimmed();
      if (!Name.isEmpty())
      {
        Candidates.append(Name);
      }
    }
    // Xfce keeps it in xfconf (xsettings channel), not in the GTK settings.ini
    QFile Xsettings(ConfigDir + QStringLiteral("/xfce4/xfconf/xfce-perchannel-xml/xsettings.xml"));
    if (Xsettings.open(QIODevice::ReadOnly))
    {
      static const QRegularExpression XfceIconTheme(
        QStringLiteral("<property\\s+name=\"IconThemeName\"[^>]*\\bvalue=\"([^\"]+)\""));
      QRegularExpressionMatch Match = XfceIconTheme.match(QString::fromUtf8(Xsettings.readAll()));
      if (Match.hasMatch())
      {
        Candidates.append(Match.captured(1).trimmed());
      }
    }
    // KDE without the Plasma platform theme plugin
    QSettings KdeGlobals(ConfigDir + QStringLiteral("/kdeglobals"), QSettings::IniFormat);
    QString KdeTheme = KdeGlobals.value(QStringLiteral("Icons/Theme")).toString().trimmed();
    if (!KdeTheme.isEmpty())
    {
      Candidates.append(KdeTheme);
    }
    Candidates << QStringLiteral("breeze") << QStringLiteral("Papirus") << QStringLiteral("Yaru")
               << QStringLiteral("elementary-xfce") << QStringLiteral("elementary") << QStringLiteral("Adwaita")
               << QStringLiteral("oxygen") << QStringLiteral("Tango");
    // Breeze has monochrome (not "-symbolic") action icons: with a dark
    // palette its dark variant (what the KDE platform theme would pick)
    QPalette Palette = QGuiApplication::palette();
    bool DarkPalette = Palette.color(QPalette::WindowText).lightness() > Palette.color(QPalette::Window).lightness();
    for (const QString & Candidate : Candidates)
    {
      if (IconThemeInstalled(Paths, Candidate))
      {
        QString Dark = Candidate + QStringLiteral("-dark");
        bool UseDark = DarkPalette && (Candidate.compare(QStringLiteral("breeze"), Qt::CaseInsensitive) == 0) &&
          IconThemeInstalled(Paths, Dark);
        QIcon::setThemeName(UseDark ? Dark : Candidate);
        break;
      }
    }
  }
}

// Icon names (file names without extension) of the current icon theme, the
// themes it inherits, the fallback theme and hicolor. A QIcon::fromTheme miss is
// slow: Qt stats every directory of a theme folder without a valid
// icon-theme.cache (often ~/.local/share/icons/hicolor or
// /var/lib/snapd/desktop/icons/hicolor; 3-10 ms per miss) and repeats that for
// each shorter "dash fallback" name (view-sort-ascending, view-sort, view).
// One scan of the theme folders (~20 ms) lets ThemeIcon skip absent names.
class ThemeIconIndex
{
public:
  // false only if no theme folder has the name (call Update first)
  bool MayContain(const QString & Name) const
  {
    return FNames.isEmpty() || FNames.contains(Name);
  }

  // Rescans when the theme or the search paths changed
  void Update()
  {
    const QStringList Paths = QIcon::themeSearchPaths();
    QString Key = QIcon::themeName() + QLatin1Char('\n') + QIcon::fallbackThemeName() + QLatin1Char('\n') +
      Paths.join(QLatin1Char('\n')) + QLatin1Char('\n') + QIcon::fallbackSearchPaths().join(QLatin1Char('\n'));
    if (Key == FKey)
    {
      return;
    }
    FKey = Key;
    FNames.clear();
    // Like QIconTheme: every search path with the theme folder adds content,
    // the first index.theme gives the parents
    QStringList Pending { QIcon::themeName(), QIcon::fallbackThemeName(), QStringLiteral("hicolor") };
    QStringList Visited;
    while (!Pending.isEmpty())
    {
      QString Theme = Pending.takeFirst();
      if (Theme.isEmpty() || Visited.contains(Theme))
      {
        continue;
      }
      Visited.append(Theme);
      bool HasIndex = false;
      for (const QString & Path : Paths)
      {
        QString Dir = Path + QLatin1Char('/') + Theme;
        if (!QFileInfo(Dir).isDir())
        {
          continue;
        }
        QString IndexFile = Dir + QStringLiteral("/index.theme");
        if (!HasIndex && QFileInfo::exists(IndexFile))
        {
          HasIndex = true;
          QSettings Index(IndexFile, QSettings::IniFormat);
          Pending += Index.value(QStringLiteral("Icon Theme/Inherits")).toStringList();
        }
        Scan(Dir, 0);
      }
    }
    // Unthemed icons directly in the fallback search paths (e.g. /usr/share/pixmaps)
    const QStringList FallbackPaths = QIcon::fallbackSearchPaths();
    for (const QString & Path : FallbackPaths)
    {
      Scan(Path, -1);
    }
  }

private:
  static bool IsIconFile(QStringView FileName, qsizetype & Dot)
  {
    Dot = FileName.lastIndexOf(QLatin1Char('.'));
    if (Dot <= 0)
    {
      return false;
    }
    QStringView Ext = FileName.mid(Dot + 1);
    return (Ext == u"png") || (Ext == u"svg") || (Ext == u"svgz") || (Ext == u"xpm");
  }

  // Depth < 0: Dir only. Descends by hand instead of QDirIterator::Subdirectories,
  // which does not enter symlinked folders (Papirus-Dark links contexts to
  // Papirus) and FollowSymlinks would stat every symlinked icon (most Yaru
  // icons are). Only entries that are not icon files are checked for folders.
  void Scan(const QString & Dir, int Depth)
  {
    QDirIterator It(Dir, QDir::AllEntries | QDir::NoDotAndDotDot | QDir::System);
    while (It.hasNext())
    {
      It.next();
      const QString FileName = It.fileName();
      qsizetype Dot = 0;
      if (IsIconFile(FileName, Dot))
      {
        FNames.insert(FileName.left(Dot));
      }
      else if ((Depth >= 0) && (Depth < MaxScanDepth) && It.fileInfo().isDir())
      {
        Scan(It.filePath(), Depth + 1);
      }
    }
  }

  // <theme>/<size>/<context>/<icon> plus some slack; also stops symlink loops
  static constexpr int MaxScanDepth = 4;

  QString FKey;
  QSet<QString> FNames;
};

// The first of the space separated freedesktop Names the icon theme has.
// Exact names only: QIcon::fromTheme would also accept a shorter "dash fallback"
// (folder-new -> folder). Adwaita and Yaru have many actions only as -symbolic.
QString ThemeIconName(const QString & Names)
{
  static ThemeIconIndex Index;
  EnsureIconTheme();
  Index.Update();
  const QStringList Candidates = Names.split(QLatin1Char(' '), Qt::SkipEmptyParts);
  for (const QString & Candidate : Candidates)
  {
    for (const QString & Name : { Candidate, Candidate + QStringLiteral("-symbolic") })
    {
      if (Index.MayContain(Name) && QIcon::hasThemeIcon(Name))
      {
        return Name;
      }
    }
  }
  return QString();
}

// GTK recolors "-symbolic" icons to the text color; Qt draws them as they
// are (dark grey), which nearly vanishes with a dark palette (GNOME dark
// style, Breeze Dark with the Adwaita/Yaru icon themes). Monochrome by
// design, so the alpha channel is kept and filled with the palette color.
class SymbolicIconEngine : public QIconEngine
{
public:
  explicit SymbolicIconEngine(const QIcon & Base) : FBase(Base) {}

  QIconEngine * clone() const override { return new SymbolicIconEngine(FBase); }
  QString key() const override { return QStringLiteral("NixSCPSymbolic"); }
  QList<QSize> availableSizes(QIcon::Mode, QIcon::State) override { return FBase.availableSizes(); }
  QSize actualSize(const QSize & Size, QIcon::Mode Mode, QIcon::State State) override
  {
    return FBase.actualSize(Size, Mode, State);
  }
  QString iconName() override { return FBase.name(); }
  bool isNull() override { return FBase.isNull(); }

  QPixmap pixmap(const QSize & Size, QIcon::Mode Mode, QIcon::State State) override
  {
    return scaledPixmap(Size, Mode, State, 1.0);
  }

  QPixmap scaledPixmap(const QSize & Size, QIcon::Mode Mode, QIcon::State State, qreal Scale) override
  {
    QColor Color = TextColor(Mode);
    QString CacheKey = QStringLiteral("%1x%2@%3/%4/%5").arg(Size.width()).arg(Size.height()).arg(Scale).arg(Color.rgba()).arg(int(State));
    auto I = FCache.constFind(CacheKey);
    if (I != FCache.constEnd())
    {
      return I.value();
    }
    QPixmap Result = FBase.pixmap(Size, Scale, QIcon::Normal, State);
    if (!Result.isNull())
    {
      QImage Image = Result.toImage().convertToFormat(QImage::Format_ARGB32_Premultiplied);
      QPainter Painter(&Image);
      Painter.setCompositionMode(QPainter::CompositionMode_SourceIn);
      Painter.fillRect(Image.rect(), Color);
      Painter.end();
      QPixmap Recolored = QPixmap::fromImage(Image);
      Recolored.setDevicePixelRatio(Result.devicePixelRatio());
      Result = Recolored;
    }
    if (FCache.size() > 64)
    {
      FCache.clear();
    }
    FCache.insert(CacheKey, Result);
    return Result;
  }

  void paint(QPainter * Painter, const QRect & Rect, QIcon::Mode Mode, QIcon::State State) override
  {
    qreal Scale = (Painter->device() != nullptr) ? Painter->device()->devicePixelRatioF() : 1.0;
    QPixmap Pixmap = scaledPixmap(Rect.size(), Mode, State, Scale);
    Painter->drawPixmap(Rect, Pixmap);
  }

private:
  static QColor TextColor(QIcon::Mode Mode)
  {
    QPalette Palette = QGuiApplication::palette();
    switch (Mode)
    {
      case QIcon::Disabled: return Palette.color(QPalette::Disabled, QPalette::WindowText);
      case QIcon::Selected: return Palette.color(QPalette::Active, QPalette::HighlightedText);
      default: return Palette.color(QPalette::Active, QPalette::WindowText);
    }
  }

  QIcon FBase;
  QHash<QString, QPixmap> FCache;
};

QIcon ThemeIcon(const QString & Names)
{
  QString Name = ThemeIconName(Names);
  if (Name.isEmpty())
  {
    return QIcon();
  }
  QIcon Result = QIcon::fromTheme(Name);
  if (Name.endsWith(QStringLiteral("-symbolic")) && !Result.isNull())
  {
    Result = QIcon(new SymbolicIconEngine(Result));
  }
  return Result;
}

// Theme icon of Name from a fallback table, else its QStyle standard icon
template<std::size_t N>
QIcon FallbackIconFor(const FallbackIcon (&Table)[N], const QString & Name)
{
  QIcon Result;
  for (const FallbackIcon & Fallback : Table)
  {
    if (Name == QLatin1String(Fallback.Icon))
    {
      Result = ThemeIcon(QLatin1String(Fallback.Theme));
      if (Result.isNull() && (Fallback.Pixmap != QStyle::SP_CustomBase) &&
          (qobject_cast<QApplication *>(QCoreApplication::instance()) != nullptr))
      {
        Result = QApplication::style()->standardIcon(Fallback.Pixmap);
      }
      break;
    }
  }
  return Result;
}

} // namespace

bool Icons::IsOwnGlyph(const QString & Name)
{
  return Glyphs::Has(Name);
}

QIcon Icons::Get(const QString & Name)
{
  static QHash<QString, QIcon> Cache;
  auto I = Cache.constFind(Name);
  if (I != Cache.constEnd())
  {
    return I.value();
  }

  if (!HasGuiApplication())
  {
    return QIcon(); // theme and style icons need the application object; not cached
  }
  // NixSCP's own glyphs first, recolored like the themes' symbolic icons
  QIcon Result = Glyphs::Get(Name);
  if (!Result.isNull())
  {
    Result = QIcon(new SymbolicIconEngine(Result));
  }
  else
  {
    Result = FallbackIconFor(FallbackIcons, Name);
    if (Result.isNull())
    {
      qWarning("Icons::Get: no icon \"%s\"", qPrintable(Name));
    }
  }

  Cache.insert(Name, Result);
  return Result;
}

QString Icons::ActionIconName(const QString & ActionName)
{
  static QHash<QString, QString> Exact;
  static QHash<QString, QString> Unversioned;
  if (Exact.isEmpty())
  {
    for (const ActionIcon & Entry : ActionIcons)
    {
      QString Action = QLatin1String(Entry.Action);
      QString Icon = QLatin1String(Entry.Icon);
      Exact.insert(Action, Icon);
      QString Stripped = StripVersion(Action);
      if (!Unversioned.contains(Stripped))
      {
        Unversioned.insert(Stripped, Icon);
      }
    }
  }
  QString Result = Exact.value(ActionName);
  if (Result.isEmpty())
  {
    Result = Unversioned.value(StripVersion(ActionName));
  }
  return Result;
}

QIcon Icons::ForAction(const QString & ActionName)
{
  QString Name = ActionIconName(ActionName);
  return Name.isEmpty() ? QIcon() : Get(Name);
}

QIcon Icons::FromTheme(const QString & Names)
{
  if (!HasGuiApplication())
  {
    return QIcon();
  }
  static QHash<QString, QIcon> Cache;
  auto I = Cache.constFind(Names);
  if (I != Cache.constEnd())
  {
    return I.value();
  }
  QIcon Result = ThemeIcon(Names);
  Cache.insert(Names, Result);
  return Result;
}

QStringList Icons::FallbackNames()
{
  QStringList Result;
  for (const FallbackIcon & Fallback : FallbackIcons)
  {
    Result.append(QLatin1String(Fallback.Icon));
  }
  return Result;
}

QStringList Icons::FallbackDialogImageNames()
{
  QStringList Result;
  for (const FallbackIcon & Fallback : FallbackDialogImages)
  {
    Result.append(QLatin1String(Fallback.Icon));
  }
  return Result;
}

QString Icons::FallbackThemeIconName(const QString & Name, bool DialogImage)
{
  if (!HasGuiApplication())
  {
    return QString();
  }
  auto Find = [&Name](const auto & Table) -> QString
  {
    for (const FallbackIcon & Fallback : Table)
    {
      if (Name == QLatin1String(Fallback.Icon))
      {
        return ThemeIconName(QLatin1String(Fallback.Theme));
      }
    }
    return QString();
  };
  return DialogImage ? Find(FallbackDialogImages) : Find(FallbackIcons);
}

QIcon Icons::Application()
{
  // NixSCP's own icon (resources/appicon.qrc, original artwork), used in every
  // build - WinSCP's application icon is never used for NixSCP itself
  static QIcon Icon;
  if (Icon.isNull())
  {
    for (int Size : {16, 22, 24, 32, 48, 64, 128, 256, 512})
    {
      Icon.addFile(QStringLiteral(":/appicon/nixscp-%1.png").arg(Size), QSize(Size, Size));
    }
    if (Icon.isNull())
    {
      Icon = QIcon::fromTheme(QStringLiteral("nixscp"), QIcon::fromTheme(QStringLiteral("network-server")));
    }
  }
  return Icon;
}

QIcon Icons::DialogImage(const QString & Name)
{
  static QHash<QString, QIcon> Cache;
  auto I = Cache.constFind(Name);
  if (I != Cache.constEnd())
  {
    return I.value();
  }

  // Like DoLoadDialogImage when the glyphs are not available (system icons)
  if (!HasGuiApplication())
  {
    return QIcon();
  }
  QIcon Result = FallbackIconFor(FallbackDialogImages, Slug(Name));
  Cache.insert(Name, Result);
  return Result;
}
