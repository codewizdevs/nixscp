// NixSCP's own toolbar glyphs (original artwork): the few actions for which
// desktop icon themes have no distinct icon. Open Terminal and Open in PuTTY
// would share the theme's one terminal icon, Synchronize and Keep Remote
// Directory up to Date its one sync icon. Drawn in black with the alpha
// channel, pixel aligned for each size, and recolored to the palette's text
// color like the themes' "-symbolic" icons (Icons.cpp, SymbolicIconEngine).
#include "gui/Glyphs.h"

#include <QPainter>
#include <QPainterPath>
#include <QPixmap>
#include <QtMath>

namespace
{

// Geometry of one size: a 16 unit grid scaled to Size pixels, strokes on
// whole pixels, their centers on pixel centers (odd widths) or edges (even)
struct Grid
{
  int Size;
  qreal Unit;
  int Stroke;

  explicit Grid(int ASize) : Size(ASize), Unit(ASize / 16.0), Stroke(qMax(1, qRound(ASize / 12.0))) {}
  // a coordinate on the grid, snapped so that a line of Stroke width is sharp
  qreal At(qreal V) const
  {
    qreal P = qRound(V * Unit);
    return (Stroke % 2 == 1) ? P + 0.5 : P;
  }
  QPointF Pt(qreal X, qreal Y) const { return QPointF(At(X), At(Y)); }
  QPen Pen(qreal Scale = 1.0) const
  {
    return QPen(Qt::black, qMax<qreal>(1.0, Stroke * Scale), Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin);
  }
};

// The arrow head of a circular arrow ending at angle A (degrees, counter-
// clockwise from 3 o'clock as QPainterPath::arcTo), pointing with the arc
void ArrowHead(QPainter & P, const Grid & G, const QPointF & Center, qreal Radius, qreal A, bool Clockwise)
{
  qreal Rad = qDegreesToRadians(A);
  QPointF Tip(Center.x() + Radius * qCos(Rad), Center.y() - Radius * qSin(Rad));
  // tangent of the motion at the tip
  QPointF T(-qSin(Rad), -qCos(Rad));
  if (Clockwise)
  {
    T = -T;
  }
  QPointF N(qCos(Rad), -qSin(Rad));
  qreal H = 3.2 * G.Unit;
  QPointF Back = Tip - T * H;
  QPolygonF Head;
  Head << Tip << Back + N * (H * 0.55) << Back - N * (H * 0.55);
  P.setPen(Qt::NoPen);
  P.setBrush(Qt::black);
  P.drawPolygon(Head);
}

void DrawArc(QPainter & P, const Grid & G, const QPointF & Center, qreal Radius, qreal From, qreal Sweep)
{
  QPainterPath Path;
  Path.arcMoveTo(QRectF(Center.x() - Radius, Center.y() - Radius, 2 * Radius, 2 * Radius), From);
  Path.arcTo(QRectF(Center.x() - Radius, Center.y() - Radius, 2 * Radius, 2 * Radius), From, Sweep);
  P.setPen(G.Pen());
  P.setBrush(Qt::NoBrush);
  P.drawPath(Path);
}

// Open Terminal: a window (title bar) with a prompt
void DrawConsole(QPainter & P, const Grid & G)
{
  QPainterPath Window;
  Window.addRoundedRect(QRectF(G.Pt(1, 2), G.Pt(15, 14)), 1.5 * G.Unit, 1.5 * G.Unit);
  P.setPen(G.Pen());
  P.setBrush(Qt::NoBrush);
  P.drawPath(Window);
  P.drawLine(G.Pt(1, 5), G.Pt(15, 5));
  P.setPen(G.Pen(1.15));
  P.drawPolyline(QPolygonF() << G.Pt(4, 7.5) << G.Pt(6.5, 9.5) << G.Pt(4, 11.5));
  P.drawLine(G.Pt(8, 11.5), G.Pt(11.5, 11.5));
}

// Open in PuTTY: a terminal screen, the prompt cut out of it
void DrawTerminal(QPainter & P, const Grid & G)
{
  QPainterPath Screen;
  Screen.addRoundedRect(QRectF(G.Pt(1, 2), G.Pt(15, 14)), 1.5 * G.Unit, 1.5 * G.Unit);
  P.setPen(Qt::NoPen);
  P.setBrush(Qt::black);
  P.drawPath(Screen);
  P.setCompositionMode(QPainter::CompositionMode_Clear);
  P.setPen(G.Pen(1.25));
  P.setBrush(Qt::NoBrush);
  P.drawPolyline(QPolygonF() << G.Pt(4, 6) << G.Pt(7, 8.5) << G.Pt(4, 11));
  P.drawLine(G.Pt(8.5, 11), G.Pt(12, 11));
  P.setCompositionMode(QPainter::CompositionMode_SourceOver);
}

// Synchronize: two arrows chasing each other around a circle
void DrawSynchronize(QPainter & P, const Grid & G)
{
  QPointF C = G.Pt(8, 8);
  qreal R = 5.2 * G.Unit;
  DrawArc(P, G, C, R, 30, 110);
  ArrowHead(P, G, C, R, 140, false);
  DrawArc(P, G, C, R, 210, 110);
  ArrowHead(P, G, C, R, 320, false);
}

// Keep remote directory up to date: a clock, with an arrow going round it
void DrawKeepUpToDate(QPainter & P, const Grid & G)
{
  QPointF C = G.Pt(8, 8.5);
  qreal R = 5.0 * G.Unit;
  P.setPen(G.Pen());
  P.setBrush(Qt::NoBrush);
  P.drawEllipse(C, R, R);
  // the hands
  P.drawLine(C, QPointF(C.x(), C.y() - 3.2 * G.Unit));
  P.drawLine(C, QPointF(C.x() + 2.4 * G.Unit, C.y()));
  // the arrow around the top right, outside the face
  qreal R2 = 7.3 * G.Unit;
  DrawArc(P, G, C, R2, 5, 75);
  ArrowHead(P, G, C, R2, 5, true);
}

} // namespace

bool Glyphs::Has(const QString & Name)
{
  return (Name == QStringLiteral("console")) || (Name == QStringLiteral("putty")) ||
    (Name == QStringLiteral("synchronize")) || (Name == QStringLiteral("keep-up-to-date"));
}

QIcon Glyphs::Get(const QString & Name)
{
  QIcon Result;
  if (!Has(Name))
  {
    return Result;
  }
  // the toolbar sizes (16/24/32, Options > Toolbar icon size), menus (16/20/22)
  // and high DPI doubles; QIcon picks the exact size, so each is drawn crisp
  for (int Size : {16, 20, 22, 24, 32, 40, 44, 48, 64})
  {
    QPixmap Pixmap(Size, Size);
    Pixmap.fill(Qt::transparent);
    QPainter Painter(&Pixmap);
    Painter.setRenderHint(QPainter::Antialiasing);
    Grid G(Size);
    if (Name == QStringLiteral("console")) DrawConsole(Painter, G);
    else if (Name == QStringLiteral("putty")) DrawTerminal(Painter, G);
    else if (Name == QStringLiteral("synchronize")) DrawSynchronize(Painter, G);
    else DrawKeepUpToDate(Painter, G);
    Painter.end();
    Result.addPixmap(Pixmap);
  }
  return Result;
}
