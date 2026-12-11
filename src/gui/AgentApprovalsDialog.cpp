#include "gui/AgentApprovalsDialog.h"
#include "gui/AgentAccessDialog.h"
#include "gui/AgentBroker.h"
#include "gui/HelpSystem.h"

#include "core/AgentAccess.h"
#include "core/Configuration.h"
#include "core/SessionData.h"

#include <QDialogButtonBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLocale>
#include <QMessageBox>
#include <QPushButton>
#include <QTimer>
#include <QToolButton>
#include <QTreeWidget>
#include <QVBoxLayout>

using namespace AgentAccess;

namespace
{

enum Column { colSite, colUntil, colLeft, colGranted };
constexpr int RoleSite = Qt::UserRole;
constexpr int RoleTimed = Qt::UserRole + 1;
constexpr int RoleUntil = Qt::UserRole + 2;

// The site in the audit log: its name, and the name agents use when different
QString LogSite(const SessionData & Data)
{
  QString Agent = AgentSiteName(Data);
  return (Agent == Data.Name) ? Data.Name : QStringLiteral("%1 [agent name: %2]").arg(Data.Name, Agent);
}

std::shared_ptr<SessionData> SiteNamed(const QString & Name)
{
  return Configuration::Instance().StoredSessions().FindByName(Name);
}

// A change of the site's approval setting, saved and logged
void SetAccess(SessionData & Data, int Access, const QString & Detail)
{
  Data.AgentAccess = Access;
  ConfirmSettings(Data);
  Configuration::Instance().Save();
  emit Configuration::Instance().StoredSessionsChanged();
  AppendAudit(LogSite(Data), QStringLiteral("settings"), Detail, QStringLiteral("by user (Agent Approvals)"));
}

}

QString AgentApprovalsDialog::TimeLeft(const QDateTime & Until)
{
  qint64 Seconds = QDateTime::currentDateTimeUtc().secsTo(Until.toUTC());
  if (Seconds <= 0)
  {
    return QStringLiteral("ended");
  }
  if (Seconds < 60)
  {
    return QStringLiteral("under a minute");
  }
  qint64 Minutes = (Seconds + 30) / 60;
  if (Minutes < 60)
  {
    return QStringLiteral("%1 min").arg(Minutes);
  }
  return (Minutes % 60 == 0) ? QStringLiteral("%1 h").arg(Minutes / 60) : QStringLiteral("%1 h %2 min").arg(Minutes / 60).arg(Minutes % 60);
}

QString AgentApprovalsDialog::WhenText(const QDateTime & Until)
{
  QDateTime Local = Until.toLocalTime();
  QDate Today = QDate::currentDate();
  QString Time = QLocale().toString(Local.time(), QLocale::ShortFormat);
  if (Local.date() == Today)
  {
    return Time;
  }
  if (Local.date() == Today.addDays(1))
  {
    return QStringLiteral("tomorrow %1").arg(Time);
  }
  return QLocale().toString(Local, QLocale::ShortFormat);
}

AgentApprovalsDialog::AgentApprovalsDialog(QWidget * Parent) : QDialog(Parent)
{
  setWindowTitle(QStringLiteral("Agent Approvals"));
  auto * Layout = new QVBoxLayout(this);
  auto * Intro = new QLabel(QStringLiteral("The sites that programs may use through Agent Access <b>without asking you for each "
    "request</b>, right now. A timed approval comes from answering a request with <b>1 hour</b> or <b>24 hours</b>, or from a "
    "program asking for a time window (<b>nixscp --allow</b>); it ends when NixSCP exits. Sites set to <b>Allowed without "
    "asking</b> are listed too."), this);
  Intro->setWordWrap(true);
  Layout->addWidget(Intro);

  auto * Body = new QHBoxLayout();
  FList = new QTreeWidget(this);
  FList->setObjectName(QStringLiteral("ApprovalsList"));
  FList->setRootIsDecorated(false);
  FList->setAllColumnsShowFocus(true);
  FList->setSelectionMode(QAbstractItemView::SingleSelection);
  FList->setHeaderLabels({QStringLiteral("Site"), QStringLiteral("Without asking until"), QStringLiteral("Time left"), QStringLiteral("Granted")});
  FList->header()->setStretchLastSection(true);
  FList->setMinimumWidth(520);
  Body->addWidget(FList, 1);

  auto * Buttons = new QVBoxLayout();
  auto Button = [this, Buttons](const QString & Caption, const QString & ObjectName, const QString & ToolTip)
  {
    auto * B = new QPushButton(Caption, this);
    B->setObjectName(ObjectName);
    B->setToolTip(ToolTip);
    B->setAutoDefault(false);
    Buttons->addWidget(B);
    return B;
  };
  FExtend = Button(QStringLiteral("Extend by 1 &hour"), QStringLiteral("ExtendHourButton"),
    QStringLiteral("One more hour on top of the time left (up to 24 hours in all)"));
  FDay = Button(QStringLiteral("Allow &24 hours"), QStringLiteral("AllowDayButton"),
    QStringLiteral("Requests run without asking for 24 hours from now"));
  FPermanent = Button(QStringLiteral("Make &permanent..."), QStringLiteral("MakePermanentButton"),
    QStringLiteral("Change the site to \"Allowed without asking\" (saved in the site's settings)"));
  Buttons->addSpacing(12);
  FRevoke = Button(QStringLiteral("&Revoke"), QStringLiteral("RevokeButton"),
    QStringLiteral("End the approval now: the next request asks you again"));
  FRevokeAll = Button(QStringLiteral("Revoke a&ll timed"), QStringLiteral("RevokeAllButton"),
    QStringLiteral("End every timed approval now; the sites set to \"Allowed without asking\" stay as they are"));
  Buttons->addSpacing(12);
  FSettings = Button(QStringLiteral("Agent Access &settings..."), QStringLiteral("SettingsButton"),
    QStringLiteral("The site's Agent Access settings: permissions, command rules, recording"));
  Buttons->addStretch();
  Body->addLayout(Buttons);
  Layout->addLayout(Body);

  FEmpty = new QLabel(QStringLiteral("No site is open to agents without asking right now.\n\nWhen a program's request asks you, "
    "answer with 1 hour or 24 hours and the site appears here; so does a site set to \"Allowed without asking\" in its Agent "
    "Access settings."), this);
  FEmpty->setObjectName(QStringLiteral("EmptyLabel"));
  FEmpty->setWordWrap(true);
  FEmpty->setAlignment(Qt::AlignCenter);
  FEmpty->setMinimumHeight(fontMetrics().lineSpacing() * 8);
  Layout->addWidget(FEmpty);

  FNote = new QLabel(this);
  FNote->setWordWrap(true);
  FNote->setTextFormat(Qt::RichText);
  Layout->addWidget(FNote);

  auto * Box = new QDialogButtonBox(QDialogButtonBox::Close | QDialogButtonBox::Help, this);
  connect(Box, &QDialogButtonBox::rejected, this, &QDialog::reject);
  connect(Box, &QDialogButtonBox::helpRequested, this, []() { HelpSystem::ShowHelp(QStringLiteral("nixscp:faq#agent-access")); });
  Layout->addWidget(Box);
  HelpSystem::InstallFormHelp(this, QStringLiteral("nixscp:faq#agent-access"));

  connect(FExtend, &QPushButton::clicked, this, [this]() { Extend(60 * 60); });
  connect(FDay, &QPushButton::clicked, this, &AgentApprovalsDialog::AllowDay);
  connect(FPermanent, &QPushButton::clicked, this, &AgentApprovalsDialog::MakePermanent);
  connect(FRevoke, &QPushButton::clicked, this, &AgentApprovalsDialog::RevokeSelected);
  connect(FRevokeAll, &QPushButton::clicked, this, &AgentApprovalsDialog::RevokeAll);
  connect(FSettings, &QPushButton::clicked, this, &AgentApprovalsDialog::OpenSettings);
  connect(FList, &QTreeWidget::itemSelectionChanged, this, &AgentApprovalsDialog::UpdateButtons);
  connect(FList, &QTreeWidget::itemDoubleClicked, this, [this]() { OpenSettings(); });
  connect(AgentBroker::Notifier(), &AgentBroker::Events::ApprovalsChanged, this, &AgentApprovalsDialog::Refresh);
  connect(&Configuration::Instance(), &Configuration::StoredSessionsChanged, this, &AgentApprovalsDialog::Refresh);
  FTick = new QTimer(this);
  FTick->setInterval(1000);
  connect(FTick, &QTimer::timeout, this, &AgentApprovalsDialog::Tick);
  FTick->start();

  Refresh();
  resize(qMax(sizeHint().width(), 760), qMax(sizeHint().height(), 420));
}

void AgentApprovalsDialog::Refresh()
{
  QString Selected = SelectedSite();
  FList->clear();
  QTreeWidgetItem * Reselect = nullptr;
  // the timed approvals, the one ending soonest first
  for (const AgentBroker::Approval & A : AgentBroker::Approvals())
  {
    auto * Item = new QTreeWidgetItem(FList);
    std::shared_ptr<SessionData> Data = SiteNamed(A.Site);
    QString Name = A.Site;
    if ((Data != nullptr) && (AgentSiteName(*Data) != Data->Name))
    {
      Name += QStringLiteral(" (agents: %1)").arg(AgentSiteName(*Data));
    }
    Item->setText(colSite, Name);
    Item->setText(colUntil, WhenText(A.Until));
    Item->setText(colLeft, TimeLeft(A.Until));
    Item->setText(colGranted, QStringLiteral("%1, %2").arg(WhenText(A.Granted), A.Origin));
    Item->setData(0, RoleSite, A.Site);
    Item->setData(0, RoleTimed, true);
    Item->setData(0, RoleUntil, A.Until);
    if (A.Site == Selected)
    {
      Reselect = Item;
    }
  }
  // the sites allowed by their settings
  for (const auto & Data : Configuration::Instance().StoredSessions().Sessions())
  {
    if ((Data->AgentAccess != amAllow) || !UsableByAgents(*Data))
    {
      continue;
    }
    auto * Item = new QTreeWidgetItem(FList);
    QString Name = Data->Name;
    if (AgentSiteName(*Data) != Data->Name)
    {
      Name += QStringLiteral(" (agents: %1)").arg(AgentSiteName(*Data));
    }
    Item->setText(colSite, Name);
    Item->setText(colUntil, QStringLiteral("always (site setting)"));
    Item->setText(colLeft, QStringLiteral("—"));
    Item->setText(colGranted, QStringLiteral("—"));
    Item->setData(0, RoleSite, Data->Name);
    Item->setData(0, RoleTimed, false);
    if (Data->Name == Selected)
    {
      Reselect = Item;
    }
  }
  bool Any = (FList->topLevelItemCount() > 0);
  FList->setVisible(Any);
  FEmpty->setVisible(!Any);
  if (Any)
  {
    for (int C = 0; C < 3; C++)
    {
      FList->resizeColumnToContents(C);
    }
    FList->setCurrentItem((Reselect != nullptr) ? Reselect : FList->topLevelItem(0));
  }
  QStringList Notes;
  if (!AgentBroker::ListenError().isEmpty())
  {
    Notes.append(QStringLiteral("<b>Agents cannot reach NixSCP:</b> %1").arg(AgentBroker::ListenError().toHtmlEscaped()));
  }
  else if (!AgentBroker::Serving())
  {
    Notes.append(QStringLiteral("Another NixSCP window serves the agents: the timed approvals given there are not shown here."));
  }
  FNote->setText(Notes.join(QStringLiteral("<br>")));
  FNote->setVisible(!Notes.isEmpty());
  UpdateButtons();
}

void AgentApprovalsDialog::Tick()
{
  QDateTime Now = QDateTime::currentDateTimeUtc();
  for (int I = 0; I < FList->topLevelItemCount(); I++)
  {
    QTreeWidgetItem * Item = FList->topLevelItem(I);
    if (!Item->data(0, RoleTimed).toBool())
    {
      continue;
    }
    QDateTime Until = Item->data(0, RoleUntil).toDateTime();
    if (Until <= Now)
    {
      // ran out: the broker no longer lists it
      Refresh();
      return;
    }
    Item->setText(colLeft, TimeLeft(Until));
  }
  UpdateButtons();
}

QString AgentApprovalsDialog::SelectedSite(bool * Timed) const
{
  QTreeWidgetItem * Item = FList->currentItem();
  if ((Item == nullptr) || !Item->isSelected())
  {
    Item = FList->selectedItems().isEmpty() ? nullptr : FList->selectedItems().first();
  }
  if (Item == nullptr)
  {
    if (Timed != nullptr) *Timed = false;
    return QString();
  }
  if (Timed != nullptr) *Timed = Item->data(0, RoleTimed).toBool();
  return Item->data(0, RoleSite).toString();
}

void AgentApprovalsDialog::UpdateButtons()
{
  bool Timed = false;
  QString Site = SelectedSite(&Timed);
  bool Selected = !Site.isEmpty();
  QDateTime Until = Timed ? AgentBroker::AllowedUntil(Site) : QDateTime();
  qint64 Left = Until.isValid() ? QDateTime::currentDateTimeUtc().secsTo(Until) : 0;
  // nothing to add once the approval is at its longest
  bool Room = (Left < MaxApprovalSeconds - 60);
  FExtend->setEnabled(Selected && Timed && Room);
  FDay->setEnabled(Selected && Timed && Room);
  FPermanent->setEnabled(Selected && Timed);
  FRevoke->setEnabled(Selected);
  FRevoke->setText(Timed || !Selected ? QStringLiteral("&Revoke") : QStringLiteral("&Ask me again"));
  FRevoke->setToolTip(Timed || !Selected ? QStringLiteral("End the approval now: the next request asks you again") :
    QStringLiteral("Change the site back to \"Ask me each time\" (saved in the site's settings)"));
  FRevokeAll->setEnabled(!AgentBroker::Approvals().isEmpty());
  FSettings->setEnabled(Selected && (SiteNamed(Site) != nullptr));
}

void AgentApprovalsDialog::Extend(qint64 Seconds)
{
  bool Timed = false;
  QString Site = SelectedSite(&Timed);
  if (Site.isEmpty() || !Timed)
  {
    return;
  }
  AgentBroker::Extend(Site, Seconds, QStringLiteral("changed by you in Agent Approvals"));
  QDateTime Until = AgentBroker::AllowedUntil(Site);
  std::shared_ptr<SessionData> Data = SiteNamed(Site);
  AppendAudit((Data != nullptr) ? LogSite(*Data) : Site, QStringLiteral("approval"),
    QStringLiteral("extended until %1").arg(Until.toLocalTime().toString(Qt::ISODate)), QStringLiteral("by user (Agent Approvals)"));
}

void AgentApprovalsDialog::AllowDay()
{
  bool Timed = false;
  QString Site = SelectedSite(&Timed);
  if (Site.isEmpty() || !Timed)
  {
    return;
  }
  AgentBroker::Allow(Site, MaxApprovalSeconds, QStringLiteral("changed by you in Agent Approvals"));
  QDateTime Until = AgentBroker::AllowedUntil(Site);
  std::shared_ptr<SessionData> Data = SiteNamed(Site);
  AppendAudit((Data != nullptr) ? LogSite(*Data) : Site, QStringLiteral("approval"),
    QStringLiteral("allowed for 24 hours, until %1").arg(Until.toLocalTime().toString(Qt::ISODate)), QStringLiteral("by user (Agent Approvals)"));
}

void AgentApprovalsDialog::MakePermanent()
{
  bool Timed = false;
  QString Site = SelectedSite(&Timed);
  std::shared_ptr<SessionData> Data = SiteNamed(Site);
  if (Site.isEmpty() || !Timed)
  {
    return;
  }
  if (Data == nullptr)
  {
    QMessageBox::warning(this, windowTitle(), QStringLiteral("The site \"%1\" is no longer saved.").arg(Site));
    return;
  }
  if (QMessageBox::question(this, windowTitle(), QStringLiteral("Allow programs to use \"%1\" without asking from now on?\n\n"
      "This changes the site's Agent Access setting to \"Allowed without asking\" and saves it. You can change it back here "
      "(Ask me again) or in the site's settings.").arg(Site), QMessageBox::Yes | QMessageBox::No, QMessageBox::No) != QMessageBox::Yes)
  {
    return;
  }
  SetAccess(*Data, amAllow, QStringLiteral("approval changed to always allow"));
  AgentBroker::Revoke(Site);
  Refresh();
}

void AgentApprovalsDialog::RevokeSelected()
{
  bool Timed = false;
  QString Site = SelectedSite(&Timed);
  if (Site.isEmpty())
  {
    return;
  }
  std::shared_ptr<SessionData> Data = SiteNamed(Site);
  if (Timed)
  {
    if (AgentBroker::Revoke(Site))
    {
      AppendAudit((Data != nullptr) ? LogSite(*Data) : Site, QStringLiteral("approval"), QStringLiteral("revoked"),
        QStringLiteral("by user (Agent Approvals)"));
    }
  }
  else if (Data != nullptr)
  {
    SetAccess(*Data, amAsk, QStringLiteral("approval changed to ask each time"));
  }
  Refresh();
}

void AgentApprovalsDialog::RevokeAll()
{
  for (const AgentBroker::Approval & A : AgentBroker::Approvals())
  {
    if (AgentBroker::Revoke(A.Site))
    {
      std::shared_ptr<SessionData> Data = SiteNamed(A.Site);
      AppendAudit((Data != nullptr) ? LogSite(*Data) : A.Site, QStringLiteral("approval"), QStringLiteral("revoked"),
        QStringLiteral("by user (Agent Approvals, all)"));
    }
  }
  Refresh();
}

void AgentApprovalsDialog::OpenSettings()
{
  std::shared_ptr<SessionData> Data = SiteNamed(SelectedSite());
  if (Data == nullptr)
  {
    return;
  }
  AgentAccessDialog Dialog(*Data, this);
  if (Dialog.exec() == QDialog::Accepted)
  {
    Configuration::Instance().Save();
    emit Configuration::Instance().StoredSessionsChanged();
    if (Data->AgentAccess != amAsk)
    {
      // a timed approval has no meaning for a site that asks never, or always
      AgentBroker::Revoke(Data->Name);
    }
    Refresh();
  }
}

void AgentApprovalsDialog::Execute(QWidget * Window)
{
  AgentApprovalsDialog Dialog(Window);
  Dialog.exec();
}

QToolButton * AgentApprovalsDialog::CreateIndicator(QWidget * Window)
{
  auto * Button = new QToolButton(Window);
  Button->setObjectName(QStringLiteral("AgentApprovalsStatusPanel"));
  Button->setAutoRaise(true);
  Button->setToolButtonStyle(Qt::ToolButtonTextOnly);
  Button->hide();
  // Shown as long as any site has Agent Access on: what is open to agents
  // right now, a timed approval first since it is the thing that changes
  auto Update = [Button]()
  {
    QList<AgentBroker::Approval> Approvals = AgentBroker::Approvals();
    QStringList Always;
    bool AnyAgentSite = false;
    for (const auto & Data : Configuration::Instance().StoredSessions().Sessions())
    {
      if ((Data->AgentAccess != amOff) && UsableByAgents(*Data))
      {
        AnyAgentSite = true;
        if (Data->AgentAccess == amAllow)
        {
          Always.append(Data->Name);
        }
      }
    }
    Button->setVisible(AnyAgentSite);
    QStringList Lines;
    for (const AgentBroker::Approval & A : Approvals)
    {
      Lines.append(QStringLiteral("%1: without asking until %2 (%3 left)").arg(A.Site, WhenText(A.Until), TimeLeft(A.Until)));
    }
    for (const QString & Name : Always)
    {
      Lines.append(QStringLiteral("%1: always allowed (site setting)").arg(Name));
    }
    if (!Approvals.isEmpty())
    {
      // the one ending first is what matters at a glance
      const AgentBroker::Approval & First = Approvals.first();
      Button->setText((Approvals.size() == 1) ?
        QStringLiteral("⏱ Agents: %1 for %2").arg(First.Site, TimeLeft(First.Until)) :
        QStringLiteral("⏱ Agents: %1 sites without asking").arg(Approvals.size()));
    }
    else if (!Always.isEmpty())
    {
      Button->setText((Always.size() == 1) ? QStringLiteral("Agents: %1 always allowed").arg(Always.first()) :
        QStringLiteral("Agents: %1 sites always allowed").arg(Always.size()));
    }
    else
    {
      Button->setText(QStringLiteral("Agents: ask each time"));
      Lines.append(QStringLiteral("No site is open to agents without asking: each request asks you."));
    }
    Button->setToolTip(Lines.join(QLatin1Char('\n')) + QStringLiteral("\n\nClick to see and change what agents may use without asking."));
  };
  QObject::connect(AgentBroker::Notifier(), &AgentBroker::Events::ApprovalsChanged, Button, Update);
  QObject::connect(&Configuration::Instance(), &Configuration::StoredSessionsChanged, Button, Update);
  auto * Timer = new QTimer(Button);
  Timer->setInterval(30 * 1000);
  QObject::connect(Timer, &QTimer::timeout, Button, Update);
  Timer->start();
  QObject::connect(Button, &QToolButton::clicked, Button, [Window]() { Execute(Window); });
  Update();
  return Button;
}
