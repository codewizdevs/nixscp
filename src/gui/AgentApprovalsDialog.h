#pragma once

#include <QDateTime>
#include <QDialog>

class QLabel;
class QPushButton;
class QTimer;
class QToolButton;
class QTreeWidget;

// Commands > Agent Approvals...: the sites programs may use through Agent
// Access without a question for each request, right now. The timed approvals
// ("1 hour", "24 hours" in a request window, nixscp --allow) with the time they
// have left, and the sites set to "Allowed without asking". From here an
// approval is extended, ended, or made permanent; a permanent one is set back
// to asking.
class AgentApprovalsDialog : public QDialog
{
  Q_OBJECT

public:
  explicit AgentApprovalsDialog(QWidget * Parent = nullptr);

  static void Execute(QWidget * Window);
  // Status bar: shown while a timed approval runs, with the time left; opens the dialog
  static QToolButton * CreateIndicator(QWidget * Window);
  // "41 min", "1 h 59 min", "under a minute"; "ended" once Until has passed
  static QString TimeLeft(const QDateTime & Until);
  // "14:32" today, "tomorrow 09:10", else date and time
  static QString WhenText(const QDateTime & Until);

private:
  QTreeWidget * FList;
  QLabel * FEmpty;
  QLabel * FNote;
  QPushButton * FExtend;
  QPushButton * FDay;
  QPushButton * FPermanent;
  QPushButton * FRevoke;
  QPushButton * FRevokeAll;
  QPushButton * FSettings;
  QTimer * FTick;

  // the rows, from the broker's approvals and the stored sites
  void Refresh();
  // the time left, once a second
  void Tick();
  void UpdateButtons();
  // the selected row's site; Timed: a timed approval, not a site setting
  QString SelectedSite(bool * Timed = nullptr) const;
  void Extend(qint64 Seconds);
  void AllowDay();
  void MakePermanent();
  void RevokeSelected();
  void RevokeAll();
  void OpenSettings();
};
