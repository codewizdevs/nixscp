#include "gui/AgentBroker.h"
#include "gui/GuiUserInterface.h"

#include "core/AgentAccess.h"
#include "core/CloudSync.h"
#include "core/ConfigVault.h"
#include "core/Configuration.h"
#include "core/FileSystem.h"
#include "core/PortForward.h"
#include "core/SecureShell.h"
#include "core/Security.h"
#include "core/SessionData.h"
#include "core/TeamSync.h"

#include <QApplication>
#include <QDateTime>
#include <QDialog>
#include <QEvent>
#include <QDir>
#include <QFontDatabase>
#include <QHBoxLayout>
#include <QHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLocalServer>
#include <QLocalSocket>
#include <QLockFile>
#include <QMutex>
#include <QPlainTextEdit>
#include <QPointer>
#include <QPushButton>
#include <QScreen>
#include <QThread>
#include <QTimer>
#include <QVBoxLayout>
#include <QWaitCondition>

#include <libssh/libssh.h>
#include <libssh/sftp.h>

#include <algorithm>
#include <atomic>
#include <fcntl.h>
#include <memory>

using namespace AgentAccess;
using AgentBroker::Approval;
using AgentBroker::Notifier;

namespace
{

// Requests running at the same time, tunnels included
constexpr int MaxJobs = 8;
// Output waiting for the client before the worker stops reading from the server
constexpr qint64 MaxPendingOutput = 8 * 1024 * 1024;
constexpr int ChunkSize = 64 * 1024;


std::atomic<int> GActiveJobs{0};
// Why the broker could not start listening (see AgentBroker::ListenError)
QString GListenError;

// Input from the client to a running job (thread-safe)
struct JobInput
{
  QMutex Mutex;
  QWaitCondition Changed;
  QByteArray Data;           // stdin (exec/shell) or file data (put)
  std::atomic<qint64> Taken{0}; // what the job took from Data and did not send yet
  bool End = false;          // frStdinEof / frDataEnd
  bool Cancelled = false;    // client gone
  bool ResizePending = false;
  int Cols = 80;
  int Rows = 24;
  std::atomic<qint64> PendingOutput{0};

  bool IsCancelled()
  {
    QMutexLocker Lock(&Mutex);
    return Cancelled;
  }
};

struct Request
{
  QString Op;                // list, exec, shell, get, put, tunnel, note-get, note-set
  QString Site;
  QString Command;
  QString Term;
  QString Remote;            // get: remote file; put: remote file or folder (may be empty)
  QString Name;              // put: local file name
  qint64 Size = -1;          // put
  int Cols = 80;
  int Rows = 24;

  QString Forward;           // tunnel: "<local port>:<host>:<port>" or a saved forward's name
  QString Text;              // note-set: the new note
  qint64 Seconds = 0;        // allow: how long requests should run without asking

  QString Detail() const
  {
    if (Op == QStringLiteral("allow")) return DurationText(Seconds);
    if (Op == QStringLiteral("exec")) return Command;
    if (Op == QStringLiteral("tunnel")) return Forward;
    if (Op == QStringLiteral("get")) return Remote;
    if (Op == QStringLiteral("put")) return Name + QStringLiteral(" -> ") + (Remote.isEmpty() ? QStringLiteral("~") : Remote);
    if (Op == QStringLiteral("note-set")) return QStringLiteral("%1 bytes").arg(Text.toUtf8().size());
    return QString();
  }
  // 0: the request needs no permission of its own (allow asks about the site as a whole)
  int Permission() const
  {
    if (Op == QStringLiteral("allow")) return 0;
    if (Op == QStringLiteral("tunnel")) return apTunnels;
    if (Op == QStringLiteral("note-get")) return apNoteRead;
    if (Op == QStringLiteral("note-set")) return apNoteWrite;
    return ((Op == QStringLiteral("get")) || (Op == QStringLiteral("put"))) ? apTransfer : apCommands;
  }
};

// A site in the audit log: its name, and the name agents use when different
QString LogName(const SessionData & Data)
{
  QString Agent = AgentSiteName(Data);
  return (Agent == Data.Name) ? Data.Name : QStringLiteral("%1 [agent name: %2]").arg(Data.Name, Agent);
}

// Never asks the person at the computer anything except a key passphrase:
// unknown host keys are refused (verify the server in NixSCP first)
class AgentUserInterface : public UserInterface
{
public:
  explicit AgentUserInterface(UserInterface * Gui) : FGui(Gui) {}

  QString Problem;

  HostKeyAnswer VerifyHostKey(const QString & Host, int, const QString &, const QString & FingerprintSHA256,
    const QString &, HostKeyState State) override
  {
    Problem = (State == HostKeyChanged) ?
      QStringLiteral("The host key of %1 has CHANGED (now %2). Agent access refuses it; connect to the site in NixSCP to check and accept the new key.")
        .arg(Host, FingerprintSHA256) :
      QStringLiteral("The host key of %1 is not known yet. Connect to the site once in NixSCP to verify and accept it.").arg(Host);
    return HostKeyCancel;
  }

  bool PromptUser(PromptKind Kind, const QString & Name, const QString & Instructions, QList<Prompt> & Prompts) override
  {
    if ((Kind == pkPassphrase) && (FGui != nullptr))
    {
      // the user unlocks the key in NixSCP; the passphrase stays in this process
      return FGui->PromptUser(Kind, Name, Instructions, Prompts);
    }
    Problem = (Kind == pkPassword) ?
      QStringLiteral("The site has no stored password, or the stored password was refused. Store the password for the site in NixSCP.") :
      QStringLiteral("The server asks for interactive authentication, which agent access does not support.");
    return false;
  }

  void DisplayBanner(const QString &, const QString &) override {}
  unsigned int QueryUser(const QString &, const QString &, unsigned int Answers) override
  {
    return (Answers & qaCancel) ? qaCancel : ((Answers & qaNo) ? qaNo : qaAbort);
  }

private:
  UserInterface * FGui;
};

// Runs one request on a worker thread
class AgentJob : public QObject
{
  Q_OBJECT

public:
  AgentJob(const SessionData & Data, const Request & Req, std::shared_ptr<JobInput> Input, UserInterface * Gui) :
    FData(Data), FRequest(Req), FInput(std::move(Input)), FUI(Gui)
  {
  }

signals:
  void Output(quint8 Type, const QByteArray & Payload);
  void Finished(int ExitCode, const QString & Error);

public slots:
  void Run()
  {
    FStarted = QDateTime::currentDateTimeUtc();
    int Code = 0;
    QString Error;
    try
    {
      SecureShell Shell(FData, &FUI);
      try
      {
        Shell.Open();
      }
      catch (const ExtException & E)
      {
        if (!FUI.Problem.isEmpty())
        {
          throw ExtException(FUI.Problem);
        }
        // with the reason ("Connection refused"...) and where NixSCP connected to
        QString Message = E.Message();
        if (!E.MoreMessages().trimmed().isEmpty())
        {
          Message += QLatin1Char(' ') + E.MoreMessages().trimmed().replace(QLatin1Char('\n'), QLatin1Char(' '));
        }
        QString Target = QStringLiteral("%1:%2").arg(FData.HostName).arg(FData.PortNumber);
        if (FData.Tunnel && !FData.TunnelHostName.isEmpty())
        {
          Target += QStringLiteral(" through %1:%2").arg(FData.TunnelHostName).arg(FData.TunnelPortNumber);
        }
        if (FData.ProxyMethod != pmNone)
        {
          Target += QStringLiteral(" via proxy %1:%2").arg(FData.ProxyHost).arg(FData.ProxyPort);
        }
        throw ExtException(QStringLiteral("%1 (site \"%2\", %3)").arg(Message, FData.Name, Target));
      }
      ssh_session Session = Shell.Session();
      if ((FRequest.Op == QStringLiteral("exec")) || (FRequest.Op == QStringLiteral("shell")))
      {
        Code = RunChannel(Session);
      }
      else if (FRequest.Op == QStringLiteral("get"))
      {
        Download(Session);
      }
      else
      {
        Upload(Session);
      }
      Shell.Close();
    }
    catch (const ExtException & E)
    {
      Code = ErrorExitCode;
      Error = E.Message().isEmpty() ? QStringLiteral("The connection failed.") : E.Message();
    }
    if (FData.AgentRecord)
    {
      SaveRecording(FStarted, LogName(FData), FRequest.Op, FRequest.Detail(), FTranscript, FTruncated, FInputBytes, Code, Error);
    }
    emit Finished(Code, Error);
  }

private:
  SessionData FData;
  Request FRequest;
  std::shared_ptr<JobInput> FInput;
  AgentUserInterface FUI;

  // transcript (SessionData::AgentRecord)
  QDateTime FStarted;
  QByteArray FTranscript;
  bool FTruncated = false;
  qint64 FInputBytes = 0;

  void Record(const QByteArray & Data)
  {
    if (!FData.AgentRecord || FTruncated)
    {
      return;
    }
    qint64 Room = MaxRecordingOutput - FTranscript.size();
    FTranscript.append(Data.left(qMax<qint64>(Room, 0)));
    FTruncated = (Data.size() > Room);
  }

  void Send(TFrame Type, const QByteArray & Payload)
  {
    if ((Type == frStdout) || (Type == frStderr))
    {
      Record(Payload);
    }
    FInput->PendingOutput += Payload.size() + 5;
    emit Output(Type, Payload);
  }

  // Waits while the client has not taken the output yet
  void Throttle()
  {
    while ((FInput->PendingOutput > MaxPendingOutput) && !FInput->IsCancelled())
    {
      QThread::msleep(5);
    }
  }

  [[noreturn]] void SessionError(ssh_session Session, const QString & What)
  {
    throw ExtException(QStringLiteral("%1: %2").arg(What, QString::fromUtf8(ssh_get_error(Session))));
  }

  int RunChannel(ssh_session Session)
  {
    ssh_channel Channel = ssh_channel_new(Session);
    if ((Channel == nullptr) || (ssh_channel_open_session(Channel) != SSH_OK))
    {
      SessionError(Session, QStringLiteral("Cannot open a session channel"));
    }
    std::unique_ptr<ssh_channel_struct, void (*)(ssh_channel)> Guard(Channel, [](ssh_channel C) { ssh_channel_close(C); ssh_channel_free(C); });
    bool Shell = (FRequest.Op == QStringLiteral("shell"));
    if (Shell)
    {
      QByteArray Term = FRequest.Term.isEmpty() ? QByteArrayLiteral("xterm-256color") : FRequest.Term.toUtf8();
      if (ssh_channel_request_pty_size(Channel, Term.constData(), FRequest.Cols, FRequest.Rows) != SSH_OK)
      {
        SessionError(Session, QStringLiteral("Cannot open a terminal"));
      }
      if (ssh_channel_request_shell(Channel) != SSH_OK)
      {
        SessionError(Session, QStringLiteral("Cannot start the shell"));
      }
    }
    else if (ssh_channel_request_exec(Channel, FRequest.Command.toUtf8().constData()) != SSH_OK)
    {
      SessionError(Session, QStringLiteral("Cannot run the command"));
    }

    bool EofSent = false;
    // input the channel did not take yet
    QByteArray Unsent;
    char Buffer[ChunkSize];
    while (!FInput->IsCancelled())
    {
      // client -> server
      bool End = false;
      bool Resize = false;
      int Cols = 0, Rows = 0;
      {
        QMutexLocker Lock(&FInput->Mutex);
        Unsent.append(FInput->Data);
        FInput->Data.clear();
        FInput->Taken = Unsent.size();
        End = FInput->End;
        Resize = FInput->ResizePending;
        FInput->ResizePending = false;
        Cols = FInput->Cols;
        Rows = FInput->Rows;
      }
      // only what the window has room for: a longer write waits inside libssh
      // and stops the output, while a program that does not read its input
      // yet may be waiting for that output to be taken
      uint32_t Room = qMin<uint64_t>(ssh_channel_window_size(Channel), static_cast<uint64_t>(Unsent.size()));
      if ((Room > 0) && !EofSent)
      {
        int N = ssh_channel_write(Channel, Unsent.constData(), Room);
        if (N == SSH_ERROR)
        {
          if (!ssh_channel_is_closed(Channel))
          {
            SessionError(Session, QStringLiteral("Cannot send input"));
          }
          // the program is gone, and with it the need for its input
          Unsent.clear();
          FInput->Taken = 0;
        }
        else if (N > 0)
        {
          Unsent.remove(0, N);
          // before the client hears of it, or its next input looks like too much
          FInput->Taken = Unsent.size();
          FInputBytes += N;
          Send(frAck, QByteArray::number(FInputBytes));
        }
      }
      if (End && !EofSent && Unsent.isEmpty())
      {
        ssh_channel_send_eof(Channel);
        EofSent = true;
      }
      if (Resize && Shell)
      {
        ssh_channel_change_pty_size(Channel, Cols, Rows);
      }

      // server -> client
      Throttle();
      bool Any = false;
      for (int IsStderr = 0; IsStderr <= 1; IsStderr++)
      {
        int N = ssh_channel_read_nonblocking(Channel, Buffer, sizeof(Buffer), IsStderr);
        if (N == SSH_ERROR)
        {
          SessionError(Session, QStringLiteral("Connection lost"));
        }
        if (N > 0)
        {
          Send(IsStderr ? frStderr : frStdout, QByteArray(Buffer, N));
          Any = true;
        }
      }
      if (!Any)
      {
        if (ssh_channel_is_eof(Channel) || ssh_channel_is_closed(Channel))
        {
          break;
        }
        int Polled = ssh_channel_poll_timeout(Channel, 20, 0);
        if (Polled == SSH_ERROR)
        {
          SessionError(Session, QStringLiteral("Connection lost"));
        }
      }
    }
    if (FInput->IsCancelled())
    {
      return ErrorExitCode;
    }
    // the exit status follows the end of the output, as late as the program
    // takes after closing it
    uint32_t ExitCode = 0;
    char * Signal = nullptr;
    int CoreDumped = 0;
    bool StatusKnown = false;
    // blocking, this call waits without a limit: a client that gave up on a
    // program still running would hold on to this job for as long as it runs
    ssh_set_blocking(Session, 0);
    while (!StatusKnown && !FInput->IsCancelled())
    {
      int Rc = ssh_channel_get_exit_state(Channel, &ExitCode, &Signal, &CoreDumped);
      if (Rc == SSH_OK)
      {
        StatusKnown = true;
      }
      else if ((Rc == SSH_ERROR) || ssh_channel_is_closed(Channel))
      {
        break;
      }
      else
      {
        QThread::msleep(20);
      }
    }
    ssh_set_blocking(Session, 1);
    if (FInput->IsCancelled())
    {
      return ErrorExitCode;
    }
    if (Signal != nullptr)
    {
      QString Name = QString::fromUtf8(Signal);
      ssh_string_free_char(Signal);
      throw ExtException(QStringLiteral("The remote command was terminated by signal %1.").arg(Name));
    }
    if (!StatusKnown)
    {
      // not 0: a caller would take the command for a success
      throw ExtException(QStringLiteral("The server did not report the exit status of the command."));
    }
    return static_cast<int>(qMin<uint32_t>(ExitCode, 254));
  }

  static QString RemotePath(const QString & Path)
  {
    // relative paths are relative to the home folder (the SFTP default)
    if (Path == QStringLiteral("~")) return QStringLiteral(".");
    if (Path.startsWith(QStringLiteral("~/"))) return Path.mid(2);
    return Path;
  }

  sftp_session OpenSftp(ssh_session Session)
  {
    sftp_session Sftp = sftp_new(Session);
    if ((Sftp == nullptr) || (sftp_init(Sftp) != SSH_OK))
    {
      if (Sftp != nullptr) sftp_free(Sftp);
      SessionError(Session, QStringLiteral("Cannot start SFTP (the server needs SFTP for file transfers)"));
    }
    return Sftp;
  }

  void Download(ssh_session Session)
  {
    sftp_session Sftp = OpenSftp(Session);
    std::unique_ptr<sftp_session_struct, void (*)(sftp_session)> SftpGuard(Sftp, sftp_free);
    QByteArray Path = RemotePath(FRequest.Remote).toUtf8();
    sftp_attributes Attributes = sftp_stat(Sftp, Path.constData());
    if (Attributes == nullptr)
    {
      throw ExtException(QStringLiteral("Cannot read \"%1\": %2").arg(FRequest.Remote, QString::fromUtf8(ssh_get_error(Session))));
    }
    bool Directory = (Attributes->type == SSH_FILEXFER_TYPE_DIRECTORY);
    quint64 Size = Attributes->size;
    sftp_attributes_free(Attributes);
    if (Directory)
    {
      throw ExtException(QStringLiteral("\"%1\" is a folder. Download folders with tar, e.g.: nixscp --connect <site> --cmd \"tar czf - %1\" > folder.tar.gz").arg(FRequest.Remote));
    }
    sftp_file File = sftp_open(Sftp, Path.constData(), O_RDONLY, 0);
    if (File == nullptr)
    {
      throw ExtException(QStringLiteral("Cannot open \"%1\": %2").arg(FRequest.Remote, QString::fromUtf8(ssh_get_error(Session))));
    }
    std::unique_ptr<sftp_file_struct, int (*)(sftp_file)> FileGuard(File, sftp_close);
    Send(frInfo, QJsonDocument(QJsonObject{{QStringLiteral("size"), static_cast<qint64>(Size)}}).toJson(QJsonDocument::Compact));
    char Buffer[ChunkSize];
    while (!FInput->IsCancelled())
    {
      Throttle();
      ssize_t N = sftp_read(File, Buffer, sizeof(Buffer));
      if (N < 0)
      {
        throw ExtException(QStringLiteral("Reading \"%1\" failed: %2").arg(FRequest.Remote, QString::fromUtf8(ssh_get_error(Session))));
      }
      if (N == 0)
      {
        break;
      }
      Send(frData, QByteArray(Buffer, static_cast<int>(N)));
    }
    Send(frDataEnd, QByteArray());
    Record(QStringLiteral("[downloaded %1 bytes]\n").arg(Size).toUtf8());
  }

  void Upload(ssh_session Session)
  {
    sftp_session Sftp = OpenSftp(Session);
    std::unique_ptr<sftp_session_struct, void (*)(sftp_session)> SftpGuard(Sftp, sftp_free);
    QString Target = RemotePath(FRequest.Remote);
    if (Target.isEmpty())
    {
      Target = FRequest.Name;
    }
    else if (sftp_attributes A = sftp_stat(Sftp, Target.toUtf8().constData()))
    {
      if (A->type == SSH_FILEXFER_TYPE_DIRECTORY)
      {
        Target = (Target.endsWith(QLatin1Char('/')) ? Target : Target + QLatin1Char('/')) + FRequest.Name;
      }
      sftp_attributes_free(A);
    }
    sftp_file File = sftp_open(Sftp, Target.toUtf8().constData(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (File == nullptr)
    {
      throw ExtException(QStringLiteral("Cannot create \"%1\": %2").arg(Target, QString::fromUtf8(ssh_get_error(Session))));
    }
    std::unique_ptr<sftp_file_struct, int (*)(sftp_file)> FileGuard(File, sftp_close);
    // ready: the client starts sending
    Send(frInfo, QJsonDocument(QJsonObject{{QStringLiteral("path"), Target}}).toJson(QJsonDocument::Compact));
    qint64 Written = 0;
    for (;;)
    {
      QByteArray Chunk;
      bool End = false;
      {
        QMutexLocker Lock(&FInput->Mutex);
        while (FInput->Data.isEmpty() && !FInput->End && !FInput->Cancelled)
        {
          FInput->Changed.wait(&FInput->Mutex, 200);
        }
        if (FInput->Cancelled)
        {
          throw ExtException(QStringLiteral("Upload cancelled."));
        }
        Chunk.swap(FInput->Data);
        FInput->Taken = Chunk.size();
        End = FInput->End;
      }
      for (qsizetype Offset = 0; Offset < Chunk.size(); )
      {
        ssize_t N = sftp_write(File, Chunk.constData() + Offset, static_cast<size_t>(qMin<qsizetype>(Chunk.size() - Offset, ChunkSize)));
        if (N < 0)
        {
          throw ExtException(QStringLiteral("Writing \"%1\" failed: %2").arg(Target, QString::fromUtf8(ssh_get_error(Session))));
        }
        Offset += N;
        Written += N;
      }
      FInput->Taken = 0;
      if (!Chunk.isEmpty())
      {
        Send(frAck, QByteArray::number(Written));
      }
      if (End)
      {
        break;
      }
    }
    if ((FRequest.Size >= 0) && (Written != FRequest.Size))
    {
      throw ExtException(QStringLiteral("Upload incomplete: %1 of %2 bytes.").arg(Written).arg(FRequest.Size));
    }
    Record(QStringLiteral("[uploaded %1 bytes to %2]\n").arg(Written).arg(Target).toUtf8());
  }
};

class Broker;

// A question to the person at the computer about a request of a program. A
// window of its own (no parent): answering it does not bring the whole NixSCP
// window to the front; it stays on top so it is not missed. The request is
// shown whole, as plain text, in a field of limited size that scrolls: neither
// its length nor markup in it can push the dangerous part or the buttons out
// of sight.
//
// Window-modal, without a parent: that blocks nothing, but keeps the question
// clickable while an application-modal dialog (the site list, Preferences, a
// dialog's exec()) is open. Qt gives the input to the newest modal window and
// drops it for every non-modal one, so a plain window's buttons would be dead
// until that dialog closes. A dialog opened after the question blocks it the
// same way; the question then puts itself back on top of Qt's modal stack.
class RequestPrompt : public QDialog
{
public:
  RequestPrompt(const QString & Question, const QString & What, const QString & Detail) : QDialog(nullptr)
  {
    setWindowTitle(QStringLiteral("NixSCP Agent Access"));
    setWindowFlag(Qt::WindowStaysOnTopHint, true);
    setWindowModality(Qt::WindowModal);
    setWindowIcon(QApplication::windowIcon());
    setAttribute(Qt::WA_DeleteOnClose);
    // a question without a request text would otherwise come up as a narrow strip
    setMinimumWidth(460);
    auto * Layout = new QVBoxLayout(this);
    for (const QString & Text : {Question, What})
    {
      auto * Label = new QLabel(VisibleText(Text, false), this);
      Label->setTextFormat(Qt::PlainText);
      Label->setWordWrap(true);
      Layout->addWidget(Label);
    }
    if (!Detail.isEmpty())
    {
      QString Shown = VisibleText(Detail, true);
      constexpr int Columns = 80;
      constexpr int MaxRows = 12;
      int Rows = 0;
      for (const QString & Line : Shown.split(QLatin1Char('\n')))
      {
        Rows += 1 + static_cast<int>(Line.size() / Columns);
      }
      if (Rows > MaxRows)
      {
        auto * Long = new QLabel(QStringLiteral("This request is long (%1 characters in %2 lines): scroll through all of it before you answer.")
          .arg(Detail.size()).arg(Detail.count(QLatin1Char('\n')) + 1), this);
        Long->setObjectName(QStringLiteral("RequestLong"));
        Long->setTextFormat(Qt::PlainText);
        Long->setWordWrap(true);
        QFont Bold = Long->font();
        Bold.setBold(true);
        Long->setFont(Bold);
        Layout->addWidget(Long);
      }
      auto * Field = new QPlainTextEdit(Shown, this);
      Field->setObjectName(QStringLiteral("RequestText"));
      Field->setReadOnly(true);
      Field->setWordWrapMode(QTextOption::WrapAnywhere);
      Field->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
      QFontMetrics Metrics(Field->font());
      Field->setMinimumWidth(Metrics.averageCharWidth() * Columns);
      Field->setFixedHeight(Metrics.lineSpacing() * qBound(2, Rows, MaxRows) + 12);
      Layout->addWidget(Field);
    }
    FButtons = new QHBoxLayout();
    FButtons->addStretch();
    Layout->addLayout(FButtons);
    if (QScreen * Screen = QApplication::primaryScreen())
    {
      setMaximumSize(Screen->availableGeometry().size() * 0.9);
    }
  }

  QPushButton * AddButton(const QString & Caption, const QString & ToolTip)
  {
    auto * Button = new QPushButton(Caption, this);
    Button->setAutoDefault(false);
    Button->setToolTip(ToolTip);
    FButtons->addWidget(Button);
    connect(Button, &QPushButton::clicked, this, [this, Button]()
    {
      FClicked = Button;
      accept();
    });
    return Button;
  }

  // nullptr when it was closed without an answer
  QPushButton * Clicked() const { return FClicked; }

  void Ask()
  {
    show();
    raise();
    activateWindow();
  }

protected:
  bool event(QEvent * Event) override
  {
    if ((Event->type() == QEvent::WindowBlocked) && !FReshowing)
    {
      // a modal dialog opened after the question: shown again, the question is
      // the newest modal window and takes the input again, the dialog too
      FReshowing = true;
      QTimer::singleShot(0, this, [this]()
      {
        if (isVisible())
        {
          hide();
          show();
          raise();
        }
        FReshowing = false;
      });
    }
    return QDialog::event(Event);
  }

private:
  QHBoxLayout * FButtons;
  QPushButton * FClicked = nullptr;
  bool FReshowing = false;
};

// One client connection
class Connection : public QObject
{
  Q_OBJECT

public:
  Connection(Broker * Owner, QLocalSocket * Socket);
  ~Connection() override;

private:
  Broker * FOwner;
  QLocalSocket * FSocket;
  FrameReader FReader;
  bool FHaveRequest = false;
  bool FDone = false;
  // nothing runs any more; goes once the last output reached the client
  bool FOver = false;
  // holds one of the MaxJobs places
  bool FHasSlot = false;
  Request FRequest;
  // the site as the user knows it (audit log): its name, and the agent name when different
  QString FLogSite;
  std::shared_ptr<JobInput> FInput = std::make_shared<JobInput>();
  QThread * FThread = nullptr;
  QPointer<RequestPrompt> FPrompt;
  // tunnel requests: the forward runs while the client stays connected
  PortForwardSpec FTunnelSpec;
  std::unique_ptr<AgentUserInterface> FTunnelUI;
  PortForward * FTunnel = nullptr;
  void StartTunnel(const SessionData & Data);
  void AnswerNote(const QString & SiteName);

  void Read();
  void Fail(const QString & Message, const QString & AuditResult = QString());
  void Finish(int Code);
  void Hangup();
  void Over();
  void ReleaseSlot();
  void Authorize();
  // the decision on the request, from the settings as they are now
  void Decide();
  void AskSettings(const SessionData & Data);
  void AskApproval(const SessionData & Data);
  void DecideAllow(const SessionData & Data);
  void AnswerAllow(const SessionData & Data, const QDateTime & Until, const QString & AuditResult);
  void Authorized(const SessionData & Data);
  void SendList();
  void Start(const SessionData & Data);
  bool CheckAccess(std::shared_ptr<SessionData> & Data, QString & Error);
};

class Broker : public QObject
{
  Q_OBJECT

public:
  Broker(QWidget * Window) : FWindow(Window), FGui(new GuiUserInterface(Window))
  {
    FServer = new QLocalServer(this);
    FServer->setSocketOptions(QLocalServer::UserAccessOption);
    connect(FServer, &QLocalServer::newConnection, this, [this]()
    {
      while (QLocalSocket * Socket = FServer->nextPendingConnection())
      {
        if (!PeerIsSameUser(Socket->socketDescriptor()))
        {
          Socket->abort();
          Socket->deleteLater();
          continue;
        }
        new Connection(this, Socket);
      }
    });
    if (!Listen())
    {
      // another NixSCP serves the agents: this one takes over when it exits
      auto * Retry = new QTimer(this);
      connect(Retry, &QTimer::timeout, this, [this, Retry]()
      {
        if (Listen())
        {
          Retry->deleteLater();
        }
      });
      Retry->start(5000);
    }
  }

  QWidget * Window() const { return FWindow; }
  UserInterface * Gui() const { return FGui; }
  bool Serving() const { return FServing; }
  bool AllowedUntilNow(const QString & Site) const
  {
    return AllowedUntil(Site).isValid();
  }
  // invalid when there is none (or it ran out)
  QDateTime AllowedUntil(const QString & Site) const
  {
    QDateTime Until = FApprovals.value(Site).Until;
    return (Until > QDateTime::currentDateTimeUtc()) ? Until : QDateTime();
  }
  void AllowFor(const QString & Site, qint64 Seconds, const QString & Origin)
  {
    QDateTime Now = QDateTime::currentDateTimeUtc();
    FApprovals.insert(Site, Approval{Site, Now, Now.addSecs(qBound<qint64>(60, Seconds, MaxApprovalSeconds)), Origin});
    emit Notifier()->ApprovalsChanged();
  }
  bool Revoke(const QString & Site)
  {
    bool Was = AllowedUntil(Site).isValid();
    FApprovals.remove(Site);
    if (Was)
    {
      emit Notifier()->ApprovalsChanged();
    }
    return Was;
  }
  // The approvals that still mean something: not run out, and for a site that
  // still exists and still asks (one switched to always, or off, needs none)
  QList<Approval> Approvals()
  {
    QList<Approval> Result;
    QDateTime Now = QDateTime::currentDateTimeUtc();
    const StoredSessionList & Stored = Configuration::Instance().StoredSessions();
    for (auto I = FApprovals.begin(); I != FApprovals.end();)
    {
      std::shared_ptr<SessionData> Data = Stored.FindByName(I->Site);
      if ((I->Until > Now) && (Data != nullptr) && (Data->AgentAccess == amAsk))
      {
        Result.append(*I);
        ++I;
      }
      else
      {
        I = FApprovals.erase(I);
      }
    }
    std::sort(Result.begin(), Result.end(), [](const Approval & A, const Approval & B) { return A.Until < B.Until; });
    return Result;
  }
  int RunningJobs = 0;

private:
  QWidget * FWindow;
  GuiUserInterface * FGui;
  QLocalServer * FServer;
  std::unique_ptr<QLockFile> FLock;
  QHash<QString, Approval> FApprovals;
  bool FServing = false;

  // One broker per user, the instance holding the lock: with it held, a socket
  // already there is what a crashed instance left, and no running one is cut off
  bool Listen()
  {
    QString Name = SocketName();
    if (FLock == nullptr)
    {
#ifdef Q_OS_WIN
      // the name of a pipe, not a path
      FLock = std::make_unique<QLockFile>(QDir::tempPath() + QLatin1Char('/') + Name + QStringLiteral(".lock"));
#else
      FLock = std::make_unique<QLockFile>(Name + QStringLiteral(".lock"));
#endif
      FLock->setStaleLockTime(0);
    }
    if (!FLock->isLocked() && !FLock->tryLock(0))
    {
      if (FLock->error() != QLockFile::LockFailedError)
      {
        ReportProblem(QStringLiteral("Cannot create %1.lock").arg(Name));
      }
      return false;
    }
    QLocalServer::removeServer(Name);
    if (!FServer->listen(Name))
    {
      ReportProblem(QStringLiteral("Cannot listen on %1: %2").arg(Name, FServer->errorString()));
      return false;
    }
    GListenError.clear();
    FServing = true;
    return true;
  }

  // Once: this runs again every few seconds
  static void ReportProblem(const QString & Problem)
  {
    if (GListenError != Problem)
    {
      GListenError = Problem;
      qWarning("NixSCP Agent Access: %s", qPrintable(Problem));
      AppendAudit(QString(), QStringLiteral("broker"), QString(), QStringLiteral("failed: ") + Problem);
    }
  }
};

Connection::Connection(Broker * Owner, QLocalSocket * Socket) : QObject(Owner), FOwner(Owner), FSocket(Socket)
{
  Socket->setParent(this);
  connect(Socket, &QLocalSocket::readyRead, this, &Connection::Read);
  connect(Socket, &QLocalSocket::bytesWritten, this, [this](qint64 Bytes) { FInput->PendingOutput -= Bytes; });
  connect(Socket, &QLocalSocket::disconnected, this, [this]()
  {
    {
      QMutexLocker Lock(&FInput->Mutex);
      FInput->Cancelled = true;
      FInput->Changed.wakeAll();
    }
    if (FPrompt)
    {
      FPrompt->reject();
    }
    if ((FTunnel != nullptr) && !FOver)
    {
      // the client ended the tunnel (Ctrl+C); Stopped deletes this connection
      FTunnel->Stop();
    }
    else if ((FThread == nullptr) || FOver)
    {
      deleteLater();
    }
  });
}

Connection::~Connection()
{
  // before FTunnelUI: the tunnel's thread may still use it
  delete FTunnel;
  FTunnel = nullptr;
  if (FThread != nullptr)
  {
    FThread->quit();
    FThread->wait();
  }
  ReleaseSlot();
}

void Connection::ReleaseSlot()
{
  if (FHasSlot)
  {
    FHasSlot = false;
    GActiveJobs--;
  }
}

void Connection::Read()
{
  QByteArray Received = FSocket->readAll();
  if (FDone)
  {
    // answered: what the client was still sending does not matter any more,
    // but it has to be taken (see Hangup)
    return;
  }
  FReader.Append(Received);
  quint8 Type = 0;
  QByteArray Payload;
  bool Error = false;
  while (!FDone && FReader.Next(Type, Payload, Error))
  {
    if (!FHaveRequest)
    {
      if (Type != frRequest)
      {
        Fail(QStringLiteral("Protocol error."));
        Hangup();
        return;
      }
      QJsonObject J = QJsonDocument::fromJson(Payload).object();
      FRequest.Op = J.value(QStringLiteral("op")).toString();
      FRequest.Site = J.value(QStringLiteral("site")).toString();
      FRequest.Command = J.value(QStringLiteral("command")).toString();
      FRequest.Term = J.value(QStringLiteral("term")).toString();
      FRequest.Remote = J.value(QStringLiteral("remote")).toString();
      FRequest.Name = J.value(QStringLiteral("name")).toString();
      FRequest.Size = J.value(QStringLiteral("size")).toInteger(-1);
      FRequest.Cols = qBound(10, J.value(QStringLiteral("cols")).toInt(80), 1000);
      FRequest.Rows = qBound(2, J.value(QStringLiteral("rows")).toInt(24), 1000);
      FRequest.Forward = J.value(QStringLiteral("forward")).toString();
      FRequest.Text = J.value(QStringLiteral("text")).toString();
      FRequest.Seconds = J.value(QStringLiteral("seconds")).toInteger(0);
      FHaveRequest = true;
      // libssh takes C strings: a NUL (\u0000 in the JSON) would end the text
      // the server gets, after the rules, the prompt and the log saw all of it
      for (const QString * Text : {&FRequest.Op, &FRequest.Site, &FRequest.Command, &FRequest.Term, &FRequest.Remote, &FRequest.Name,
        &FRequest.Forward, &FRequest.Text})
      {
        if (Text->contains(QChar(0)))
        {
          Fail(QStringLiteral("A request cannot contain a NUL character."), QStringLiteral("denied: NUL character in the request"));
          return;
        }
        // and all of them go out as UTF-8: what was checked, shown and logged has
        // to be what the server gets
        if (!ExactUtf8(*Text))
        {
          Fail(QStringLiteral("A request must be valid Unicode text: no lone surrogates, no byte order mark at the start."),
            QStringLiteral("denied: invalid text in the request"));
          return;
        }
      }
      Authorize();
      continue;
    }
    bool TooMuch = false;
    {
      QMutexLocker Lock(&FInput->Mutex);
      switch (Type)
      {
        case frStdin:
        case frData:
          FInput->Data.append(Payload);
          TooMuch = (FInput->Data.size() + FInput->Taken > MaxBufferedInput);
          break;
        case frStdinEof:
        case frDataEnd:
          FInput->End = true;
          break;
        case frResize:
        {
          QJsonObject J = QJsonDocument::fromJson(Payload).object();
          FInput->Cols = qBound(10, J.value(QStringLiteral("cols")).toInt(80), 1000);
          FInput->Rows = qBound(2, J.value(QStringLiteral("rows")).toInt(24), 1000);
          FInput->ResizePending = true;
          break;
        }
        default:
          break;
      }
      FInput->Changed.wakeAll();
    }
    if (TooMuch)
    {
      // a client waits for frAck: memory must not depend on one that does not
      Fail(QStringLiteral("Protocol error: more input than the flow control allows."));
      Hangup();
      return;
    }
  }
  if (Error)
  {
    Fail(QStringLiteral("Protocol error."));
    Hangup();
  }
}

// The answer goes out and the client hangs up after reading it. Not the other
// way round: closing a socket with input not taken yet resets it, and the
// client, typically still sending stdin to a program that ended, would lose
// the output, the exit code or the error message waiting for it.
void Connection::Hangup()
{
  if (FSocket->state() == QLocalSocket::ConnectedState)
  {
    FSocket->disconnectFromServer();
  }
}

void Connection::Fail(const QString & Message, const QString & AuditResult)
{
  if (FDone)
  {
    return;
  }
  if (!AuditResult.isEmpty())
  {
    AppendAudit(FLogSite.isEmpty() ? FRequest.Site : FLogSite, FRequest.Op, FRequest.Detail(), AuditResult);
  }
  FDone = true;
  if (FSocket->state() == QLocalSocket::ConnectedState)
  {
    FSocket->write(Frame(frError, Message.toUtf8()));
    FSocket->flush();
  }
}

void Connection::Finish(int Code)
{
  if (FDone)
  {
    return;
  }
  FDone = true;
  if (FSocket->state() == QLocalSocket::ConnectedState)
  {
    FSocket->write(Frame(frExit, QJsonDocument(QJsonObject{{QStringLiteral("code"), Code}}).toJson(QJsonDocument::Compact)));
    FSocket->flush();
  }
}

void Connection::Over()
{
  FOver = true;
  // otherwise the socket is still writing out what the client has not read
  // yet: deleting it now would cut that off, disconnected deletes this later
  if (FSocket->state() == QLocalSocket::UnconnectedState)
  {
    deleteLater();
  }
}

bool Connection::CheckAccess(std::shared_ptr<SessionData> & Data, QString & Error)
{
  // by the name agents see: the site's agent name, else its name
  bool Ambiguous = false;
  QStringList Alternatives;
  Data = FindAgentSite(Configuration::Instance().StoredSessions(), FRequest.Site, &Ambiguous, &Alternatives);
  if (Ambiguous)
  {
    Error = QStringLiteral("More than one site is available to agents as \"%1\", so it is not clear which server is meant.").arg(FRequest.Site);
    if (!Alternatives.isEmpty())
    {
      QStringList Quoted;
      for (const QString & Name : Alternatives)
      {
        Quoted.append(QStringLiteral("\"%1\"").arg(Name));
      }
      Error += QStringLiteral(" Each is available under its site name: %1 (\"nixscp --list\" shows their servers).").arg(Quoted.join(QStringLiteral(", ")));
    }
    else
    {
      Error += QStringLiteral(" The user gives each its own name in NixSCP (site settings: Agent Access...).");
    }
    return false;
  }
  if (Data == nullptr)
  {
    Error = QStringLiteral("Site \"%1\" is not available to agents. Run \"nixscp --list\" for the sites you may use; "
      "the user enables others in NixSCP (site settings: Agent Access...).").arg(FRequest.Site);
    return false;
  }
  FLogSite = LogName(*Data);
  if (Data->NoteOnly && (FRequest.Op != QStringLiteral("note-get")) && (FRequest.Op != QStringLiteral("note-set")))
  {
    Error = QStringLiteral("\"%1\" is a note, not a server: only --note and --note-set work for it.").arg(FRequest.Site);
    return false;
  }
  if ((FRequest.Permission() != 0) && !(Data->AgentPermissions & FRequest.Permission()))
  {
    Error = QStringLiteral("Site \"%1\" does not allow %2 for agents.").arg(FRequest.Site,
      (FRequest.Permission() == apTransfer) ? QStringLiteral("file transfers") :
      (FRequest.Permission() == apTunnels) ? QStringLiteral("tunnels") :
      (FRequest.Permission() == apNoteRead) ? QStringLiteral("reading its note") :
      (FRequest.Permission() == apNoteWrite) ? QStringLiteral("editing its note") : QStringLiteral("commands"));
    return false;
  }
  if (FRequest.Op == QStringLiteral("note-set"))
  {
    QString Why;
    if (!NoteAcceptable(FRequest.Text, &Why))
    {
      Error = Why;
      return false;
    }
    // an agent may do what its user may: a team's note needs an owner or admin,
    // or team edits on
    if (!TeamSync::Instance().NoteOf(*Data).CanEdit)
    {
      Error = QStringLiteral("Site \"%1\" is shared by a team, and only the team's owners and admins can edit its note.").arg(FRequest.Site);
      return false;
    }
  }
  if ((FRequest.Op == QStringLiteral("put")) && (Data->AgentPermissions & apDownloadOnly))
  {
    Error = QStringLiteral("Site \"%1\" allows downloads only; uploads are not allowed for agents.").arg(FRequest.Site);
    return false;
  }
  // the question shows "a.txt -> /srv/in": "../x" would land somewhere else
  if ((FRequest.Op == QStringLiteral("put")) && (FRequest.Name.contains(QLatin1Char('/')) || FRequest.Name.contains(QLatin1Char('\\')) ||
      (FRequest.Name == QStringLiteral(".")) || (FRequest.Name == QStringLiteral(".."))))
  {
    Error = QStringLiteral("The file name of an upload cannot contain a path. Give the folder as the remote file.");
    return false;
  }
  if ((FRequest.Op == QStringLiteral("shell")) && HasCommandRules(*Data))
  {
    Error = QStringLiteral("Site \"%1\" restricts the commands agents may run, so an interactive shell is not available. "
      "Run commands with --cmd.").arg(FRequest.Site);
    return false;
  }
  if (FRequest.Op == QStringLiteral("tunnel"))
  {
    // the name of one of the site's saved forwards (which may contain a
    // colon), or "<local port>:<host>:<port>"
    bool Found = false;
    for (const PortForwardSpec & Spec : PortForwardSpec::LoadAll(Data->PortForwards))
    {
      if (Spec.Name.compare(FRequest.Forward, Qt::CaseInsensitive) == 0)
      {
        FTunnelSpec = Spec;
        Found = true;
        break;
      }
    }
    if (!Found && !FRequest.Forward.contains(QLatin1Char(':')))
    {
      Error = QStringLiteral("Site \"%1\" has no saved tunnel \"%2\". Give <local port>:<host>:<port> instead.")
        .arg(FRequest.Site, FRequest.Forward);
      return false;
    }
    if (!Found && !PortForwardSpec::Parse(FRequest.Forward, FTunnelSpec, &Error))
    {
      return false;
    }
    if (FTunnelSpec.LocalPort < 1024)
    {
      Error = QStringLiteral("Use a local port from 1024 up.");
      return false;
    }
  }
  QString Reason;
  if ((FRequest.Op == QStringLiteral("exec")) && !CommandAllowed(*Data, FRequest.Command, &Reason))
  {
    Error = QStringLiteral("%1 Run \"nixscp --list\" to see what is permitted.").arg(Reason);
    return false;
  }
  return true;
}

void Connection::Authorize()
{
  static const QStringList Ops{QStringLiteral("list"), QStringLiteral("exec"), QStringLiteral("shell"), QStringLiteral("get"),
    QStringLiteral("put"), QStringLiteral("tunnel"), QStringLiteral("note-get"), QStringLiteral("note-set"), QStringLiteral("allow")};
  if (!Ops.contains(FRequest.Op))
  {
    Fail(QStringLiteral("Unknown request."));
    return;
  }
  if ((FRequest.Op == QStringLiteral("allow")) && ((FRequest.Seconds < 60) || (FRequest.Seconds > MaxApprovalSeconds)))
  {
    Fail(QStringLiteral("An approval runs from one minute to 24 hours."), QStringLiteral("denied: invalid duration"));
    return;
  }
  // the saved passwords must be encrypted, so that a program cannot simply
  // read them from the configuration file: the NixSCP password (Pro, the whole
  // file) or a master password (passwords only)
  if (!AgentAccess::PasswordsProtected())
  {
    Fail(QStringLiteral("Agent access needs the saved passwords encrypted. In NixSCP, set a master password "
      "(Preferences > Security), or use your NixSCP Pro password, which encrypts the whole configuration."),
      QStringLiteral("denied: passwords not encrypted"));
    return;
  }
  if (FRequest.Op == QStringLiteral("list"))
  {
    SendList();
    return;
  }
  Decide();
}

void Connection::Decide()
{
  std::shared_ptr<SessionData> Data;
  QString Error;
  if (!CheckAccess(Data, Error))
  {
    Fail(Error, QStringLiteral("denied: not allowed - ") + Error);
  }
  else if (!SettingsConfirmed(*Data))
  {
    AskSettings(*Data);
  }
  else if (FRequest.Op == QStringLiteral("allow"))
  {
    DecideAllow(*Data);
  }
  else if ((Data->AgentAccess == amAsk) && !FOwner->AllowedUntilNow(Data->Name))
  {
    AskApproval(*Data);
  }
  else
  {
    Authorized(*Data);
  }
}

// nixscp --allow: a program asks for a time in which its requests for the site
// run without a question each. Nothing to ask when the site is allowed anyway,
// or already allowed for at least that long; otherwise the user decides, and
// may give less.
void Connection::DecideAllow(const SessionData & Data)
{
  if (Data.AgentAccess != amAsk)
  {
    AnswerAllow(Data, QDateTime(), QStringLiteral("not needed: allowed without asking"));
    return;
  }
  QDateTime Until = FOwner->AllowedUntil(Data.Name);
  QDateTime Asked = QDateTime::currentDateTimeUtc().addSecs(FRequest.Seconds);
  if (Until.isValid() && (Until >= Asked))
  {
    AnswerAllow(Data, Until, QStringLiteral("not needed: already allowed until ") + Until.toLocalTime().toString(Qt::ISODate));
    return;
  }
  QString State = Until.isValid() ?
    QStringLiteral("Right now its requests run without asking for another %1 (until %2).")
      .arg(DurationText(qMax<qint64>(60, QDateTime::currentDateTimeUtc().secsTo(Until))), QLocale().toString(Until.toLocalTime().time(), QLocale::ShortFormat)) :
    QStringLiteral("Right now each of its requests asks you.");
  auto * Box = new RequestPrompt((FRequest.Site == Data.Name) ?
    QStringLiteral("A program asks to use the site \"%1\" for %2 without asking you for each request.").arg(Data.Name, DurationText(FRequest.Seconds)) :
    QStringLiteral("A program asks to use the site \"%1\" (agents know it as \"%2\") for %3 without asking you for each request.")
      .arg(Data.Name, FRequest.Site, DurationText(FRequest.Seconds)),
    State + QStringLiteral(" You can allow less, and change or end an approval any time under Commands > Agent Approvals."), QString());
  // what the program asked for, and the same choices as a request window: the
  // user decides, the program only names what it wants
  QPushButton * Full = Box->AddButton(QStringLiteral("Allow %1").arg(DurationText(FRequest.Seconds)),
    QStringLiteral("Requests for this site run without asking for %1 from now").arg(DurationText(FRequest.Seconds)));
  QPushButton * Hour = nullptr;
  if (FRequest.Seconds > 60 * 60)
  {
    Hour = Box->AddButton(QStringLiteral("1 hour"), QStringLiteral("Less than asked: requests run without asking for one hour from now"));
  }
  QPushButton * Day = nullptr;
  if (FRequest.Seconds < MaxApprovalSeconds)
  {
    Day = Box->AddButton(QStringLiteral("24 hours"), QStringLiteral("More than asked: requests run without asking for 24 hours from now "
      "(change or end it under Commands > Agent Approvals)"));
  }
  QPushButton * Always = Box->AddButton(QStringLiteral("Always"), QStringLiteral("Allow requests for this site without asking from now on "
    "(changeable in the site settings: Agent Access..., or under Commands > Agent Approvals)"));
  Box->AddButton(QStringLiteral("Deny"), QStringLiteral("Keep asking for each request"))->setDefault(true);
  FPrompt = Box;
  QString AskedName = Data.Name;
  connect(Box, &QDialog::finished, this, [this, Box, Full, Hour, Day, Always, AskedName]()
  {
    FPrompt.clear();
    QPushButton * Clicked = Box->Clicked();
    if (FInput->IsCancelled())
    {
      Fail(QString(), QStringLiteral("denied: the program went away"));
      return;
    }
    if ((Clicked == nullptr) || ((Clicked != Full) && (Clicked != Hour) && (Clicked != Day) && (Clicked != Always)))
    {
      Fail(QStringLiteral("The user denied the request in NixSCP."), QStringLiteral("denied: by user"));
      return;
    }
    std::shared_ptr<SessionData> Data;
    QString Error;
    if (!CheckAccess(Data, Error))
    {
      Fail(Error, QStringLiteral("denied: not allowed - ") + Error);
      return;
    }
    if ((Data->Name != AskedName) || !SettingsConfirmed(*Data) || (Data->AgentAccess != amAsk))
    {
      Fail(QStringLiteral("The settings of the site changed while NixSCP was asking."), QStringLiteral("denied: settings changed meanwhile"));
      return;
    }
    if (Clicked == Always)
    {
      // stored: the site is allowed without asking from now on
      Data->AgentAccess = amAllow;
      ConfirmSettings(*Data);
      Configuration::Instance().Save();
      AppendAudit(LogName(*Data), QStringLiteral("settings"), QStringLiteral("approval changed to always allow"), QStringLiteral("by user"));
      FOwner->Revoke(Data->Name);
      AnswerAllow(*Data, QDateTime(), QStringLiteral("allowed by user: always"));
      return;
    }
    qint64 Seconds = (Clicked == Full) ? FRequest.Seconds : (Clicked == Day) ? MaxApprovalSeconds : 60 * 60;
    FOwner->AllowFor(Data->Name, Seconds, QStringLiteral("asked for by a program, allowed by you"));
    AnswerAllow(*Data, FOwner->AllowedUntil(Data->Name), QStringLiteral("allowed by user: ") + DurationText(Seconds));
  });
  Box->Ask();
}

// The answer to an allow request: JSON on standard output. Until is invalid
// for a site allowed without asking anyway.
void Connection::AnswerAllow(const SessionData & Data, const QDateTime & Until, const QString & AuditResult)
{
  if (FDone)
  {
    return;
  }
  if (!AppendAudit(LogName(Data), FRequest.Op, FRequest.Detail(), AuditResult))
  {
    Fail(QStringLiteral("The agent access log cannot be written, so NixSCP refuses agent requests."));
    return;
  }
  QJsonObject Answer{{QStringLiteral("site"), FRequest.Site}, {QStringLiteral("always"), !Until.isValid()}};
  if (Until.isValid())
  {
    Answer.insert(QStringLiteral("allowed_until"), Until.toLocalTime().toString(Qt::ISODate));
    Answer.insert(QStringLiteral("seconds_left"), qMax<qint64>(0, qRound64(QDateTime::currentDateTimeUtc().msecsTo(Until) / 1000.0)));
  }
  FSocket->write(Frame(frStdout, QJsonDocument(Answer).toJson(QJsonDocument::Compact) + '\n'));
  Finish(0);
}

void Connection::AskSettings(const SessionData & Data)
{
  QString Shown = SettingsText(Data);
  auto * Box = new RequestPrompt(QStringLiteral("A program wants to use the site \"%1\", whose Agent Access settings are new, or "
    "were changed outside this question. With a master password alone, any program can edit them in the configuration file.").arg(Data.Name),
    QStringLiteral("Accept them only if they are what you set:"), Shown);
  QPushButton * Accept = Box->AddButton(QStringLiteral("Accept these settings"), QStringLiteral("Trust these settings until they change"));
  Box->AddButton(QStringLiteral("Deny"), QStringLiteral("Refuse this request and keep asking"));
  FPrompt = Box;
  connect(Box, &QDialog::finished, this, [this, Box, Accept, Shown]()
  {
    FPrompt.clear();
    if (FInput->IsCancelled())
    {
      Fail(QString(), QStringLiteral("denied: the program went away"));
      return;
    }
    if (Box->Clicked() != Accept)
    {
      Fail(QStringLiteral("The user did not accept the Agent Access settings of the site in NixSCP."), QStringLiteral("denied: settings not accepted"));
      return;
    }
    std::shared_ptr<SessionData> Data;
    QString Error;
    if (!CheckAccess(Data, Error) || (SettingsText(*Data) != Shown))
    {
      Fail(QStringLiteral("The settings of the site changed while NixSCP was asking about them."), QStringLiteral("denied: settings changed meanwhile"));
      return;
    }
    if (!ConfirmSettings(*Data))
    {
      Fail(QStringLiteral("NixSCP cannot store that the settings were accepted."), QStringLiteral("denied: cannot store the accepted settings"));
      return;
    }
    AppendAudit(LogName(*Data), QStringLiteral("settings"), SettingsText(*Data), QStringLiteral("accepted by user"));
    Decide();
  });
  Box->Ask();
}

void Connection::AskApproval(const SessionData & Data)
{
  QString What, Detail;
  if (FRequest.Op == QStringLiteral("exec"))
  {
    What = QStringLiteral("Run command:");
    Detail = FRequest.Command;
  }
  else if (FRequest.Op == QStringLiteral("shell"))
  {
    What = QStringLiteral("Open an interactive shell.");
  }
  else if (FRequest.Op == QStringLiteral("get"))
  {
    What = QStringLiteral("Download file:");
    Detail = FRequest.Remote;
  }
  else if (FRequest.Op == QStringLiteral("tunnel"))
  {
    What = QStringLiteral("Open a tunnel:");
    Detail = QStringLiteral("127.0.0.1:%1").arg(FTunnelSpec.Text());
  }
  else if (FRequest.Op == QStringLiteral("note-get"))
  {
    What = QStringLiteral("Read the site's note.");
  }
  else if (FRequest.Op == QStringLiteral("note-set"))
  {
    What = QStringLiteral("Replace the site's note with:");
    Detail = FRequest.Text.isEmpty() ? QStringLiteral("(an empty note)") : FRequest.Text;
  }
  else
  {
    What = QStringLiteral("Upload file:");
    Detail = FRequest.Detail();
  }
  // the name the request used: the agent name, or the site name while another site has the same agent name
  auto * Box = new RequestPrompt((FRequest.Site == Data.Name) ?
    QStringLiteral("A program wants to use the site \"%1\".").arg(Data.Name) :
    QStringLiteral("A program wants to use the site \"%1\" (agents know it as \"%2\").").arg(Data.Name, FRequest.Site),
    What, Detail);
  QPushButton * Once = Box->AddButton(QStringLiteral("Allow once"), QStringLiteral("Allow this request only"));
  QPushButton * Hour = Box->AddButton(QStringLiteral("1 hour"), QStringLiteral("Allow requests for this site for one hour without asking "
    "(change or end it under Commands > Agent Approvals)"));
  QPushButton * Day = Box->AddButton(QStringLiteral("24 hours"), QStringLiteral("Allow requests for this site for 24 hours without asking "
    "(change or end it under Commands > Agent Approvals)"));
  QPushButton * Always = Box->AddButton(QStringLiteral("Always"), QStringLiteral("Allow requests for this site without asking from now on "
    "(changeable in the site settings: Agent Access...)"));
  // Enter or a stray key press must not approve a request
  Box->AddButton(QStringLiteral("Deny"), QString())->setDefault(true);
  FPrompt = Box;
  QString Asked = Data.Name;
  connect(Box, &QDialog::finished, this, [this, Box, Once, Hour, Day, Always, Asked]()
  {
    // reject() after the answer must not answer a second time
    FPrompt.clear();
    QPushButton * Clicked = Box->Clicked();
    if (FInput->IsCancelled())
    {
      // not the user's decision: the program gave up on the question
      Fail(QString(), QStringLiteral("denied: the program went away"));
      return;
    }
    if ((Clicked != Once) && (Clicked != Hour) && (Clicked != Day) && (Clicked != Always))
    {
      Fail(QStringLiteral("The user denied the request in NixSCP."), QStringLiteral("denied: by user"));
      return;
    }
    // the settings as they are now: the question may have been open for long
    std::shared_ptr<SessionData> Data;
    QString Error;
    if (!CheckAccess(Data, Error))
    {
      Fail(Error, QStringLiteral("denied: not allowed - ") + Error);
      return;
    }
    if ((Data->Name != Asked) || !SettingsConfirmed(*Data))
    {
      Fail(QStringLiteral("The settings of the site changed while NixSCP was asking."), QStringLiteral("denied: settings changed meanwhile"));
      return;
    }
    if (Clicked == Hour)
    {
      FOwner->AllowFor(Data->Name, 60 * 60, QStringLiteral("allowed by you in a request window"));
    }
    else if (Clicked == Day)
    {
      FOwner->AllowFor(Data->Name, 24 * 60 * 60, QStringLiteral("allowed by you in a request window"));
    }
    else if (Clicked == Always)
    {
      // stored: the site is allowed without asking from now on
      Data->AgentAccess = amAllow;
      ConfirmSettings(*Data);
      Configuration::Instance().Save();
      AppendAudit(LogName(*Data), QStringLiteral("settings"), QStringLiteral("approval changed to always allow"), QStringLiteral("by user"));
    }
    Authorized(*Data);
  });
  Box->Ask();
}

void Connection::SendList()
{
  QJsonArray Sites;
  const StoredSessionList & Stored = Configuration::Instance().StoredSessions();
  // two sites with one agent name are listed by their site names (AgentAddress)
  const QHash<QString, int> Use = AgentNameUse(Stored);
  for (const auto & Data : Stored.Sessions())
  {
    if (!UsableByAgents(*Data))
    {
      continue;
    }
    Sites.append(QJsonObject{
      {QStringLiteral("name"), AgentAddress(*Data, Use)},
      // a note item has no server
      {QStringLiteral("kind"), Data->NoteOnly ? QStringLiteral("note") : QStringLiteral("site")},
      {QStringLiteral("host"), Data->NoteOnly ? QString() : Data->HostName},
      {QStringLiteral("user"), Data->NoteOnly ? QString() : Data->UserName},
      {QStringLiteral("port"), Data->NoteOnly ? 0 : Data->PortNumber},
      {QStringLiteral("permissions"), PermissionsText(Data->NoteOnly ? (Data->AgentPermissions & (apNoteRead | apNoteWrite)) : Data->AgentPermissions) +
        (HasCommandRules(*Data) ? QStringLiteral(" (restricted commands)") : QString())},
      {QStringLiteral("approval"), ((Data->AgentAccess == amAsk) || !SettingsConfirmed(*Data)) ? QStringLiteral("ask") : QStringLiteral("none")},
    });
    // a timed approval: requests run without asking until then
    QDateTime Until = FOwner->AllowedUntil(Data->Name);
    if ((Data->AgentAccess == amAsk) && Until.isValid())
    {
      QJsonObject Site = Sites.last().toObject();
      Site.insert(QStringLiteral("allowed_until"), Until.toLocalTime().toString(Qt::ISODate));
      Sites[Sites.size() - 1] = Site;
    }
  }
  if (!AppendAudit(QString(), FRequest.Op, QString(), QStringLiteral("allowed")))
  {
    Fail(QStringLiteral("The agent access log cannot be written, so NixSCP refuses agent requests."));
    return;
  }
  FSocket->write(Frame(frList, QJsonDocument(Sites).toJson(QJsonDocument::Compact)));
  Finish(0);
}

void Connection::Authorized(const SessionData & Data)
{
  if (FDone)
  {
    return;
  }
  if (GActiveJobs >= MaxJobs)
  {
    Fail(QStringLiteral("Too many agent requests are running; try again shortly."), QStringLiteral("denied: busy"));
    return;
  }
  // no request without its line in the log: that is what the log is for
  QString Result = (Data.AgentRecord && !CanRecord()) ?
    QStringLiteral("allowed; not recorded: recordings need the NixSCP password") : QStringLiteral("allowed");
  if (!AppendAudit(LogName(Data), FRequest.Op, FRequest.Detail(), Result))
  {
    Fail(QStringLiteral("The agent access log cannot be written, so NixSCP refuses agent requests."));
    return;
  }
  if ((FRequest.Op == QStringLiteral("note-get")) || (FRequest.Op == QStringLiteral("note-set")))
  {
    AnswerNote(Data.Name);
    return;
  }
  GActiveJobs++;
  FHasSlot = true;
  Start(Data);
}

// Notes need no connection: the stored site has them
void Connection::AnswerNote(const QString & SiteName)
{
  std::shared_ptr<SessionData> Site = Configuration::Instance().StoredSessions().FindByName(SiteName);
  if (Site == nullptr)
  {
    Fail(QStringLiteral("The site is no longer there."), QStringLiteral("failed: site gone"));
    return;
  }
  if (FRequest.Op == QStringLiteral("note-get"))
  {
    // the note as the user sees it (a team's, from its note channel, or their own)
    QByteArray Note = TeamSync::Instance().NoteOf(*Site).Text.toUtf8();
    if (!Note.isEmpty() && !Note.endsWith('\n'))
    {
      Note += '\n';
    }
    FSocket->write(Frame(frStdout, Note));
    Finish(0);
    return;
  }
  // saved where the user would save it; a team's note channel answers later
  QPointer<Connection> Self(this);
  TeamSync::Instance().SaveNote(SiteName, FRequest.Text, [Self](bool Ok, const QString & Error)
  {
    if (Self == nullptr)
    {
      return;
    }
    if (!Ok)
    {
      Self->Fail(Error, QStringLiteral("failed: ") + Error);
      return;
    }
    emit Configuration::Instance().StoredSessionsChanged();
    Self->Finish(0);
  });
}

void Connection::StartTunnel(const SessionData & Data)
{
  FTunnelUI = std::make_unique<AgentUserInterface>(FOwner->Gui());
  FTunnel = new PortForward(Data, FTunnelSpec, FTunnelUI.get(), this);
  QDateTime Started = QDateTime::currentDateTimeUtc();
  connect(FTunnel, &PortForward::Started, this, [this](bool Ok, const QString &)
  {
    if (Ok && (FSocket->state() == QLocalSocket::ConnectedState))
    {
      FSocket->write(Frame(frInfo, QJsonDocument(QJsonObject{
        {QStringLiteral("listening"), QStringLiteral("127.0.0.1:%1").arg(FTunnelSpec.LocalPort)},
        {QStringLiteral("target"), QStringLiteral("%1:%2").arg(FTunnelSpec.Host).arg(FTunnelSpec.Port)}}).toJson(QJsonDocument::Compact)));
    }
  });
  connect(FTunnel, &PortForward::ConnectionFailed, this, [this](const QString & Error)
  {
    if (FSocket->state() == QLocalSocket::ConnectedState)
    {
      FSocket->write(Frame(frStderr, (QStringLiteral("nixscp: ") + Error + QLatin1Char('\n')).toUtf8()));
    }
  });
  connect(FTunnel, &PortForward::Stopped, this, [this, Data, Started](const QString & AError)
  {
    ReleaseSlot();
    QString Error = (!AError.isEmpty() && !FTunnelUI->Problem.isEmpty()) ? FTunnelUI->Problem : AError;
    if (Data.AgentRecord)
    {
      SaveRecording(Started, LogName(Data), FRequest.Op, FRequest.Detail(),
        QStringLiteral("[tunnel 127.0.0.1:%1, %2 bytes forwarded]\n").arg(FTunnelSpec.Text()).arg(FTunnel->BytesTransferred()).toUtf8(),
        false, 0, 0, Error);
    }
    if (!Error.isEmpty())
    {
      AppendAudit(LogName(Data), FRequest.Op, FRequest.Detail(), QStringLiteral("failed: ") + Error);
      Fail(Error);
    }
    else
    {
      Finish(0);
    }
    Over();
  });
  FTunnel->Start();
}

void Connection::Start(const SessionData & Data)
{
  if (FRequest.Op == QStringLiteral("tunnel"))
  {
    StartTunnel(Data);
    return;
  }
  FThread = new QThread(this);
  auto * Job = new AgentJob(Data, FRequest, FInput, FOwner->Gui());
  Job->moveToThread(FThread);
  connect(FThread, &QThread::started, Job, &AgentJob::Run);
  connect(FThread, &QThread::finished, Job, &QObject::deleteLater);
  connect(Job, &AgentJob::Output, this, [this](quint8 Type, const QByteArray & Payload)
  {
    if (FSocket->state() == QLocalSocket::ConnectedState)
    {
      FSocket->write(Frame(static_cast<TFrame>(Type), Payload));
    }
    else
    {
      FInput->PendingOutput -= Payload.size() + 5;
    }
  });
  connect(Job, &AgentJob::Finished, this, [this](int Code, const QString & Error)
  {
    FThread->quit();
    ReleaseSlot();
    if (!Error.isEmpty())
    {
      AppendAudit(FLogSite.isEmpty() ? FRequest.Site : FLogSite, FRequest.Op, FRequest.Detail(), QStringLiteral("failed: ") + Error);
      Fail(Error);
    }
    else
    {
      Finish(Code);
    }
    Over();
  });
  FThread->start();
}

QPointer<Broker> GBroker;

}

namespace AgentBroker
{

void Start(QWidget * Window)
{
  if (GBroker == nullptr)
  {
    GBroker = new Broker(Window);
  }
}

int ActiveJobs()
{
  return GActiveJobs;
}

QString ListenError()
{
  return GListenError;
}

bool Serving()
{
  return (GBroker != nullptr) && GBroker->Serving();
}

QList<Approval> Approvals()
{
  return (GBroker != nullptr) ? GBroker->Approvals() : QList<Approval>();
}

QDateTime AllowedUntil(const QString & Site)
{
  return (GBroker != nullptr) ? GBroker->AllowedUntil(Site) : QDateTime();
}

void Allow(const QString & Site, qint64 Seconds, const QString & Origin)
{
  if (GBroker != nullptr)
  {
    GBroker->AllowFor(Site, Seconds, Origin);
  }
}

void Extend(const QString & Site, qint64 Seconds, const QString & Origin)
{
  if (GBroker != nullptr)
  {
    QDateTime Now = QDateTime::currentDateTimeUtc();
    QDateTime Until = GBroker->AllowedUntil(Site);
    qint64 Left = Until.isValid() ? Now.secsTo(Until) : 0;
    GBroker->AllowFor(Site, qMin(Left + Seconds, MaxApprovalSeconds), Origin);
  }
}

bool Revoke(const QString & Site)
{
  return (GBroker != nullptr) && GBroker->Revoke(Site);
}

Events * Notifier()
{
  static Events * Instance = new Events();
  return Instance;
}

}

#include "AgentBroker.moc"
