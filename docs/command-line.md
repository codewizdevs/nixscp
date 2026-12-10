# Running nixscp from the terminal

NixSCP's agent commands (`nixscp --list`, `--connect`, `--get`, `--put`, `--tunnel`, `--note`, `--mcp`; see
[Agent Access](agent-access.md)) and the script client `nixscp-cli` are run from a terminal. Whether typing `nixscp`
there finds the program depends on how NixSCP was installed.

## Linux

- **Ubuntu, Debian and Fedora packages:** `nixscp` and `nixscp-cli` are installed into `/usr/bin`, so they work in
  every terminal right away.
- **AppImage:** nothing is installed, so the terminal does not know `nixscp`. Give the file a short name on your
  `PATH`, for example:

  ```bash
  mkdir -p ~/.local/bin
  mv ~/Downloads/NixSCP-*-x86_64.AppImage ~/.local/bin/nixscp
  chmod +x ~/.local/bin/nixscp
  nixscp --list
  ```

  `~/.local/bin` is on the `PATH` of Ubuntu, Debian and Fedora when it exists (open a new terminal after creating it).
  The AppImage runs `nixscp`; for `nixscp-cli`, extract it once with `./nixscp --appimage-extract` and use
  `squashfs-root/usr/bin/nixscp-cli`, or install the `.deb` or `.rpm`.

## Windows

The installer offers **Add nixscp-cli to PATH** (on by default). With it, `nixscp` and `nixscp-cli` work in a new
Command Prompt or PowerShell window; windows that were already open keep the old `PATH`, so open a new one. If the
option was off, or you use the portable zip, either run the installer again and tick it, or add the NixSCP folder
(`C:\Program Files\NixSCP` by default, or the folder you unzipped) to `PATH` by hand: Start › "Edit the system
environment variables" › **Environment Variables** › `Path` › **New**.

`nixscp.exe` is a windowed program. Started without arguments it opens the NixSCP window and the prompt returns at once,
which is expected. With an agent command (`nixscp --list`) it writes to the console it was started from. In PowerShell
the prompt can come back before the output; press Enter if the output seems to be missing, or use Command Prompt.

## macOS

Installed with Homebrew (`brew install --cask codewizdevs/nixscp/nixscp`), both `nixscp` and
`nixscp-cli` are already on the `PATH`; nothing more to do.

The `.dmg` installs `NixSCP.app`, and nothing is placed on the `PATH`. The programs are inside the app:
`/Applications/NixSCP.app/Contents/MacOS/NixSCP` (the `nixscp` program) and `.../MacOS/nixscp-cli`. Link them once:

```bash
sudo mkdir -p /usr/local/bin
sudo ln -sf /Applications/NixSCP.app/Contents/MacOS/NixSCP /usr/local/bin/nixscp
sudo ln -sf /Applications/NixSCP.app/Contents/MacOS/nixscp-cli /usr/local/bin/nixscp-cli
nixscp --list
```

Without `sudo`, put the links in a folder of your own and add it to the `PATH` in `~/.zshrc`:

```bash
mkdir -p ~/bin
ln -sf /Applications/NixSCP.app/Contents/MacOS/NixSCP ~/bin/nixscp
ln -sf /Applications/NixSCP.app/Contents/MacOS/nixscp-cli ~/bin/nixscp-cli
echo 'export PATH="$HOME/bin:$PATH"' >> ~/.zshrc
```

Then open a new terminal window. If NixSCP was installed somewhere else than `/Applications`, use that path.

## Checking

`nixscp --help` prints the agent commands; `nixscp-cli /help` prints the script client's options. If a command prints
nothing at all on Linux or macOS, the shell found another `nixscp` first: `which nixscp` (or `where nixscp` on
Windows) shows which program runs.

AI tools that start `nixscp` themselves (the [MCP server](mcp.md)) have their own `PATH`, often shorter than your
terminal's: give them the full path to the program in their configuration when `nixscp` alone is not found.
