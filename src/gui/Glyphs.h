// NixSCP's own toolbar glyphs (original artwork), see Glyphs.cpp
#pragma once

#include <QIcon>
#include <QString>

namespace Glyphs
{
  // Whether Name ("console", "putty", "synchronize", "keep-up-to-date") is drawn by NixSCP
  bool Has(const QString & Name);
  // The glyph in black with alpha, in every toolbar and menu size; null for other names.
  // Icons::Get recolors it to the palette's text color.
  QIcon Get(const QString & Name);
}
