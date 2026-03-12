# CORTEX DFIR — VS Code & GitHub Setup Guide

Complete step-by-step instructions to get this project running locally
in VS Code and published to GitHub with auto-deployment.

---

## PART 1 — Local Setup in VS Code

### Step 1: Install Prerequisites

Download and install (if not already installed):

| Tool | Download | Required Version |
|------|----------|-----------------|
| Node.js | https://nodejs.org (LTS) | 18 or higher |
| Git | https://git-scm.com | Any recent |
| VS Code | https://code.visualstudio.com | Any recent |

Verify installation by opening a terminal and running:
```bash
node --version    # Should show v18.x.x or higher
npm --version     # Should show 9.x.x or higher
git --version     # Should show git version 2.x.x
```

---

### Step 2: Get the Project Files

**Option A — You have the files already (downloaded from Claude)**

Unzip/place the project folder somewhere on your machine, for example:
```
C:\Users\YourName\Projects\cortex-dfir-platform\   (Windows)
~/Projects/cortex-dfir-platform/                    (Mac/Linux)
```

**Option B — Clone from GitHub (after Step 4 below)**
```bash
git clone https://github.com/YOUR_USERNAME/cortex-dfir-platform.git
cd cortex-dfir-platform
```

---

### Step 3: Open in VS Code

**Method 1 — From terminal:**
```bash
cd cortex-dfir-platform
code .
```

**Method 2 — From VS Code:**
1. Open VS Code
2. File → Open Folder
3. Select the `cortex-dfir-platform` folder
4. Click "Open"

---

### Step 4: Install Recommended Extensions

When VS Code opens the project, you'll see a popup:
> "This workspace has extension recommendations. Would you like to install them?"

Click **"Install All"** — this installs:
- Prettier (auto-formatting)
- ESLint (linting)
- ES7 React Snippets
- GitLens (Git integration)
- One Dark Pro (dark theme)

Or install manually: press `Ctrl+Shift+X` (Extensions panel) and search each name.

---

### Step 5: Install Dependencies

Open VS Code's integrated terminal: `` Ctrl+` `` (backtick)

```bash
npm install
```

You'll see npm downloading packages into `node_modules/`. This takes 30–60 seconds.

---

### Step 6: Start the Development Server

```bash
npm run dev
```

Expected output:
```
  VITE v5.x.x  ready in 312 ms

  ➜  Local:   http://localhost:3000/
  ➜  Network: http://192.168.x.x:3000/
```

Your browser will open automatically to `http://localhost:3000`.

You should see the **CORTEX boot screen** animate and load the platform.

**Hot reload is active** — any changes you save in VS Code instantly update in the browser.

---

### Step 7: Verify Everything Works

Walk through this checklist:
- [ ] Boot sequence animates (11 lines of init text)
- [ ] SIEM Dashboard loads with animated counters
- [ ] Alert queue shows 8 alerts with pulsing OPEN alerts
- [ ] ATT&CK heat map renders all 12 tactics
- [ ] Navigate to Case Files — all 6 cases visible
- [ ] Search works (try searching "cobalt" or "ransomware")
- [ ] Click IR-2024-002 — opens case detail
- [ ] All 5 tabs work: Attack Graph, IOCs, Log Evidence, MITRE ATT&CK, Analysis
- [ ] Log search highlights keywords
- [ ] IOC type filter works, resets on case change
- [ ] Back button returns to case list

---

## PART 2 — GitHub Setup

### Step 1: Create a GitHub Account

If you don't have one: https://github.com/signup (free)

---

### Step 2: Create a New Repository

1. Go to https://github.com/new
2. Fill in:
   - **Repository name:** `cortex-dfir-platform`
   - **Description:** `CORTEX DFIR Platform — Professional Incident Response Investigation Lab | SOC Portfolio`
   - **Visibility:** ✅ Public (required for free GitHub Pages)
   - **DO NOT** check "Add a README file" (we have one)
   - **DO NOT** add .gitignore (we have one)
3. Click **"Create repository"**

---

### Step 3: Connect Local Project to GitHub

In VS Code terminal:

```bash
# Make sure you're in the project folder
cd cortex-dfir-platform

# Initialize git (if not already done)
git init

# Set your identity (first time only)
git config --global user.name "Your Name"
git config --global user.email "your@email.com"

# Stage all files
git add .

# Create first commit
git commit -m "feat: initial commit — CORTEX DFIR Platform v5.0"

# Rename branch to main (modern standard)
git branch -M main

# Connect to your GitHub repo (replace YOUR_USERNAME)
git remote add origin https://github.com/YOUR_USERNAME/cortex-dfir-platform.git

# Push to GitHub
git push -u origin main
```

You'll be prompted to authenticate with GitHub. Use your GitHub username and a Personal Access Token (PAT) as the password.

**Getting a PAT:**
1. GitHub → Settings → Developer settings → Personal access tokens → Tokens (classic)
2. Generate new token → check `repo` scope
3. Copy the token — use it as your password when pushing

---

### Step 4: Enable GitHub Pages (Auto-Deploy)

1. Go to your repository on GitHub
2. Click **Settings** tab
3. Scroll to **Pages** (left sidebar)
4. Under **Source** → select **"GitHub Actions"**
5. Click **Save**

The `.github/workflows/deploy.yml` file in this project will now automatically build and deploy your site every time you push to `main`.

Wait ~2 minutes, then check the **Actions** tab on your repo to see the deployment progress.

Your live URL will be:
```
https://YOUR_USERNAME.github.io/cortex-dfir-platform/
```

---

### Step 5: Fix GitHub Pages Base URL (if needed)

If the site deploys but assets don't load, update `vite.config.js`:

```js
export default defineConfig({
  plugins: [react()],
  base: '/cortex-dfir-platform/',  // Add this line
  // ... rest of config
})
```

Then commit and push:
```bash
git add vite.config.js
git commit -m "fix: set base path for GitHub Pages"
git push
```

---

## PART 3 — Daily Workflow

### Making Changes

```bash
# 1. Edit files in VS Code
# 2. Save (Ctrl+S) — changes appear instantly in browser

# 3. When ready to publish:
git add .
git commit -m "feat: description of your changes"
git push
```

GitHub Actions automatically redeploys within ~2 minutes.

---

### Useful VS Code Keyboard Shortcuts

| Action | Windows | Mac |
|--------|---------|-----|
| Open terminal | `` Ctrl+` `` | `` Ctrl+` `` |
| Open file | `Ctrl+P` | `Cmd+P` |
| Format file | `Shift+Alt+F` | `Shift+Option+F` |
| Toggle sidebar | `Ctrl+B` | `Cmd+B` |
| Git panel | `Ctrl+Shift+G` | `Cmd+Shift+G` |
| Search all files | `Ctrl+Shift+F` | `Cmd+Shift+F` |
| Command palette | `Ctrl+Shift+P` | `Cmd+Shift+P` |

---

### Git Quick Reference

```bash
git status                    # See what files changed
git diff                      # See exact changes
git add .                     # Stage all changes
git add src/App.jsx           # Stage specific file
git commit -m "message"       # Commit with message
git push                      # Push to GitHub
git pull                      # Pull latest from GitHub
git log --oneline             # See commit history
```

---

## PART 4 — Customising for Your Portfolio

### Update the Analyst Names
In `src/App.jsx`, search for `analyst:` and replace with your own name or keep as-is.

### Add Your GitHub/LinkedIn Links
In the README.md, update the live demo URL and add your contact info.

### Add a Profile Section
Consider adding a "Built by" section to the platform footer with your name and links.

### Extend with More Cases
Each case follows the same data structure. Copy an existing case object and modify it to add new scenarios.

---

## Troubleshooting

**Port 3000 already in use:**
```bash
npm run dev -- --port 3001
```

**node_modules missing:**
```bash
npm install
```

**Git push rejected:**
```bash
git pull origin main --rebase
git push
```

**GitHub Pages shows 404:**
- Check Actions tab for build errors
- Verify Settings → Pages → Source is set to "GitHub Actions"
- Wait 5 minutes and refresh

**Blank screen on GitHub Pages:**
- Add `base: '/cortex-dfir-platform/'` to vite.config.js (see Step 5 above)

---

*Setup complete. Your CORTEX DFIR Platform is now live and portfolio-ready.*
