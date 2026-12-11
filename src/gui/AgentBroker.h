#pragma once

#include <QDateTime>
#include <QList>
#include <QObject>

class QWidget;

// The agent access broker: the local socket programs talk to, the questions to
// the user, and the timed approvals ("1 hour", "24 hours", nixscp --allow) that
// let a site set to "Ask me each time" run requests without asking for a while.
// Approvals live in memory: they end when NixSCP exits.
namespace AgentBroker
{
  // Starts listening (once per process); Window parents the approval prompts
  void Start(QWidget * Window);
  // Number of requests running now, tunnels included (tests, diagnostics)
  int ActiveJobs();
  // Why agents cannot reach this instance, when it is not just that another
  // NixSCP serves them; empty when all is well
  QString ListenError();
  // This instance serves the agents (not another NixSCP window)
  bool Serving();

  struct Approval
  {
    QString Site;          // the site name as the user knows it
    QDateTime Granted;     // when it was given (or last changed)
    QDateTime Until;       // when it ends
    QString Origin;        // how it came about, for the user: "you, in a request window"...
  };
  // The approvals running now, the one ending soonest first
  QList<Approval> Approvals();
  // When requests for Site run without asking; invalid when they do not
  QDateTime AllowedUntil(const QString & Site);
  // Lets requests for Site run without asking for Seconds from now (at most
  // MaxApprovalSeconds), replacing an earlier approval. Origin is shown to the user.
  void Allow(const QString & Site, qint64 Seconds, const QString & Origin);
  // Adds Seconds to the approval of Site (none: from now), capped at
  // MaxApprovalSeconds from now
  void Extend(const QString & Site, qint64 Seconds, const QString & Origin);
  // Ends the approval of Site now; false when there was none
  bool Revoke(const QString & Site);

  // Signals about the approvals, for the windows that show them
  class Events : public QObject
  {
    Q_OBJECT
  signals:
    void ApprovalsChanged();
  };
  Events * Notifier();
}
