# HexGuard Hunt

A Linux desktop application for REST API security testing. HexGuard Hunt pairs an Electron/React interface with the HexStrike AI backend, which orchestrates external security tools over the Model Context Protocol (MCP) and uses Google Gemini to analyze results and draft reports.

Intended for penetration testers, bug bounty hunters, and application security teams working on systems they are authorized to test.

## Features

- **Discovery**: endpoint, directory, subdomain, and parameter discovery (ffuf, gobuster, katana, subfinder, arjun)
- **Assessment**: vulnerability scanning, authentication and authorization checks, IDOR workflows, misconfiguration detection (nuclei, wapiti, nikto, ZAP)
- **Targeted testing**: SQL injection and XSS (sqlmap, dalfox)
- **AI analysis**: Gemini interprets scan output, summarizes findings, and suggests remediation
- **Reporting**: consolidated findings exported as structured assessment reports
- **Voice input**: offline speech-to-text through faster-whisper
- **Tool management**: availability status for every installed tool, shown in Settings

## Architecture

```
Desktop client (Electron + React + Vite)
        |
        |  HTTP, 127.0.0.1:8888
        v
Backend (Flask + HexStrike AI)
  |-- Google Gemini API      analysis and reporting
  |-- MCP orchestration      tool execution
  |-- faster-whisper         voice transcription
        |
        v
Security tools on $PATH (ffuf, nuclei, sqlmap, nmap, ZAP, ...)
```

| Component        | Technology                  |
| ---------------- | --------------------------- |
| Desktop          | Electron, React, Vite, TypeScript |
| Backend          | Python, Flask               |
| Orchestration    | HexStrike AI, MCP (FastMCP) |
| AI               | Google Gemini               |
| Transcription    | faster-whisper              |
| Package manager  | pnpm 10.8.0                 |

## Requirements

Ubuntu or Debian is assumed in the commands below. Other distributions work with equivalent packages.

| Dependency | Version                  |
| ---------- | ------------------------ |
| Python     | 3.10+                    |
| Node.js    | 20+ (22 LTS recommended) |
| pnpm       | 10.8.0 (exact)           |
| Go         | 1.21+ (optional, for Go-based tools) |
| ffmpeg     | any recent               |
| pipx       | any recent               |

You also need a Google Gemini API key from [Google AI Studio](https://aistudio.google.com/app/apikey).

## Installation

### 1. System packages

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-dev pipx ffmpeg git curl \
    build-essential libffi-dev
```

### 2. Node.js and pnpm

```bash
curl -fsSL https://fnm.vercel.app/install | bash
source ~/.bashrc
fnm install 22
fnm use 22
npm install -g pnpm@10.8.0
```

The workspace is pinned to pnpm 10.8.0. Other versions may fail to install.

### 3. Clone

```bash
git clone https://github.com/amnxlab/HexGuard-Hunt.git
cd HexGuard-Hunt
```

### 4. Backend

```bash
cd hexstrike-ai
python3 -m venv hexstrike-env
source hexstrike-env/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
cd ..
```

The faster-whisper base model (about 145 MB) is downloaded from Hugging Face the first time voice input is used.

### 5. Desktop

```bash
pnpm install
pnpm --filter @hexguard/desktop build
```

### 6. Security tools

The backend can only use tools that are installed and on `$PATH`.

Core:

```bash
sudo apt install -y ffuf sqlmap nmap
```

Extended:

```bash
sudo apt install -y gobuster feroxbuster amass nikto wpscan hydra john hashcat \
    zaproxy binwalk libimage-exiftool-perl

pipx ensurepath
pipx install wafw00f
pipx install wapiti3
pipx install arjun
pipx install volatility3
```

Go-based:

```bash
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/projectdiscovery/katana/cmd/katana@latest
go install github.com/hahwul/dalfox/v2@latest

echo 'export PATH="$PATH:$(go env GOPATH)/bin"' >> ~/.bashrc
source ~/.bashrc
```

If wafw00f, nikto, or wapiti are missing at startup, the startup manager attempts to install them.

## Usage

Run the backend and the desktop app in separate terminals.

**Backend**

```bash
cd hexstrike-ai
source hexstrike-env/bin/activate
python3 hexstrike_server.py
```

The server listens on `http://127.0.0.1:8888`. Use `--port <n>` to change the port and `--debug` for verbose logging.

**Desktop**

```bash
pnpm dev:linux
```

or

```bash
./scripts/start-desktop-linux.sh
```

**First run**

1. Open **Settings**.
2. Paste your Gemini API key, choose a model, and click **Save & Connect**.
3. Confirm the HexStrike AI indicator is green and your installed tools are listed as available.

The API key is stored in the local application configuration, outside the repository, and is sent only to Google's API. Model availability and quotas depend on your Google account. See Google AI Studio for current limits.

## Configuration

### Ports

| Service             | Port | Notes                  |
| ------------------- | ---- | ---------------------- |
| HexStrike backend   | 8888 | Flask REST API         |
| Vite dev server     | 5173 | Development only       |
| OWASP ZAP           | 8090 | Optional               |

Keep all services bound to `127.0.0.1` unless remote access is required and secured.

### OWASP ZAP (optional)

```bash
zaproxy -daemon -host 127.0.0.1 -port 8090 -config api.key=<your-key>
```

Do not use `api.disablekey=true` outside an isolated local machine.

### Electron flags

The Linux launch script passes `--disable-gpu`, `--use-gl=swiftshader`, and `--no-sandbox` for compatibility with headless and GPU-limited systems. Remove `--no-sandbox` for packaged or shared builds.

## Troubleshooting

| Problem                          | Fix |
| -------------------------------- | --- |
| HexStrike AI shows disconnected  | Start the backend (see Usage) and restart the desktop app. |
| Gemini quota exceeded            | Pick a different model in Settings, or check your quota in Google AI Studio. |
| Voice input does nothing         | Check that the backend is running, `ffmpeg -version` works, microphone access is allowed, and the Whisper model finished downloading. Backend logs show transcription errors. |
| `pnpm install` fails             | Run `pnpm --version`. Reinstall with `npm install -g pnpm@10.8.0` if it is not 10.8.0. |
| `pip install` fails              | Install `build-essential python3-dev libffi-dev`, activate the venv, and retry. |
| A tool is not detected           | Run `which <tool>`. For Go tools, make sure `$(go env GOPATH)/bin` is on `$PATH`. |

Quick tool check:

```bash
ffuf -V; sqlmap --version; nmap --version; nuclei -version; wafw00f --version
```

## Responsible use

Use HexGuard Hunt only against systems you own or have written permission to test. You are responsible for complying with applicable laws, program scopes, and rate limits.

AI-generated findings can be wrong. Verify every finding manually before reporting it or acting on it.

Do not commit API keys, scan output, or discovered credentials to version control.

## Project structure

```
HexGuard-Hunt/
|-- hexstrike-ai/
|   |-- hexstrike_server.py
|   `-- requirements.txt
|-- packages/
|   `-- desktop/
|-- scripts/
|   `-- start-desktop-linux.sh
|-- package.json
|-- pnpm-workspace.yaml
|-- REQUIREMENTS.md
`-- README.md
```

## Contributing

1. Fork the repository and create a branch: `git checkout -b feature/<name>`
2. Make your changes and test them locally.
3. Open a pull request describing the change and how you tested it.

## Acknowledgments

Built on [HexStrike AI](https://github.com/0x4m4/hexstrike-ai), Google Gemini, the Model Context Protocol, Electron, React, Flask, faster-whisper, ProjectDiscovery, and OWASP ZAP.
