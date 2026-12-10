// NixSCP Teams on the phone (core/TeamSync): the teams and their members
// and invites; create, rename, delete, leave, join with an invite code,
// share a site folder. Each operation answers with finished(op, ok, error,
// data). A team's sites appear in the site list as "Team: <name>/...".
#pragma once

#include <QObject>
#include <QVariantList>
#include <QVariantMap>

class TeamsModel : public QObject
{
  Q_OBJECT
  // [{uuid, name, folder, role, canEdit, members, needsRotation, keyReady, error, conflict}]
  Q_PROPERTY(QVariantList teams READ teams NOTIFY changed)
  Q_PROPERTY(bool available READ available NOTIFY changed)
  Q_PROPERTY(bool busy READ busy NOTIFY busyChanged)

public:
  explicit TeamsModel(QObject * Parent = nullptr);
  void Start();
  QVariantList teams() const;
  bool available() const;
  bool busy() const { return FBusy > 0; }

  Q_INVOKABLE void refresh();
  Q_INVOKABLE void create(const QString & Name);
  Q_INVOKABLE void rename(const QString & Uuid, const QString & Name);
  Q_INVOKABLE void remove(const QString & Uuid);
  Q_INVOKABLE void leave(const QString & Uuid);
  // a team that fails verification leaves this phone; KeepSites: they stay as a plain folder
  Q_INVOKABLE void forget(const QString & Uuid, bool KeepSites);
  Q_INVOKABLE void join(const QString & Code);
  // the sites of a folder of the site list move into the team
  Q_INVOKABLE void shareFolder(const QString & Uuid, const QString & Folder, bool Move);
  // Role: admin or member; data: the code to hand over
  Q_INVOKABLE void invite(const QString & Uuid, const QString & Role, int Days);
  // data: {uuid, list: [{id, role, expires_at...}]}
  Q_INVOKABLE void invites(const QString & Uuid);
  Q_INVOKABLE void revokeInvite(const QString & Uuid, const QString & Id);
  // data: {uuid, list: [{user_uuid, email, role, fingerprint, gone, unusable...}]}
  Q_INVOKABLE void members(const QString & Uuid);
  Q_INVOKABLE void setRole(const QString & Uuid, const QString & User, const QString & Role);
  Q_INVOKABLE void removeMember(const QString & Uuid, const QString & User);
  // the folders of the site list that are not team folders
  Q_INVOKABLE QStringList localFolders() const;
  // the sites of the site list that are not in a team (stored names)
  Q_INVOKABLE QStringList localSites() const;
  // the team's shared sites, relative to its folder ("sub/site")
  Q_INVOKABLE QStringList sharedSites(const QString & Uuid) const;
  // shares a site of the site list (stored name); Move: it leaves the
  // personal sites, otherwise a copy is shared
  Q_INVOKABLE void shareSite(const QString & Uuid, const QString & Site, const QString & Subfolder, bool Move);
  // stops sharing (names relative to the team's folder, "sub/" for a
  // folder); KeepCopy: they move to the personal sites
  Q_INVOKABLE void unshare(const QString & Uuid, const QStringList & Names, bool KeepCopy);
  // the team of a stored site name: {uuid, name, relative, canEdit}, or empty
  Q_INVOKABLE QVariantMap siteTeam(const QString & Site) const;
  // a conflict of the team: KeepLocal pushes this phone's sites over the team's
  Q_INVOKABLE void resolveConflict(const QString & Uuid, bool KeepLocal);
  // data: {uuid, list: [{version, created_at, user_email...}]}, newest first
  Q_INVOKABLE void history(const QString & Uuid);
  Q_INVOKABLE void restore(const QString & Uuid, double Version);
  // this account's key fingerprint, for comparing with colleagues
  Q_INVOKABLE QString fingerprint() const;

signals:
  void changed();
  void busyChanged();
  void finished(const QString & op, bool ok, const QString & error, const QVariant & data);
  // a sync brought changes of a team's sites
  void sitesReceived(const QString & team, int added, int removed, int changed);

private:
  int FBusy = 0;
  std::function<void(bool, const QString &)> Done(const QString & Op);
};
