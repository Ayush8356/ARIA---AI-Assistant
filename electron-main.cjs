const { app, BrowserWindow, Menu } = require("electron");
const path = require("path");
const { spawn } = require("child_process");

let serverProcess = null;
let mainWindow = null;
let isDev = process.env.NODE_ENV !== "production";

function startExpressServer() {
  console.log("[Electron Main] Spawning backend full-stack Express server...");
  
  // Launch backend node server (tsx with server.ts in development, or node dist/server.cjs in production)
  if (isDev) {
    serverProcess = spawn("npx", ["tsx", "server.ts"], {
      cwd: __dirname,
      shell: true,
      env: { ...process.env, NODE_ENV: "development", PORT: "3000" }
    });
  } else {
    serverProcess = spawn("node", ["dist/server.cjs"], {
      cwd: __dirname,
      shell: true,
      env: { ...process.env, NODE_ENV: "production", PORT: "3000" }
    });
  }

  serverProcess.stdout.on("data", (chunk) => {
    const dataStr = chunk.toString();
    console.log(`[Express]: ${dataStr}`);
    
    // Once backend says it is listening, open Electron browser window
    if (dataStr.includes("Server running") || dataStr.includes("3000") || dataStr.includes("http")) {
      createWindow();
    }
  });

  serverProcess.stderr.on("data", (chunk) => {
    console.error(`[Express Error]: ${chunk.toString()}`);
  });

  serverProcess.on("close", (code) => {
    console.log(`[Electron Main] Express server exited with code ${code}`);
  });
}

function createWindow() {
  if (mainWindow) return;

  mainWindow = new BrowserWindow({
    width: 1360,
    height: 850,
    title: "Project AEGIS - Autonomous Swarm Intelligence",
    backgroundColor: "#06040f",
    show: false, // Don't show immediately to prevent flash
    webPreferences: {
      nodeIntegration: false,
      contextIsolation: true,
      devTools: true
    }
  });

  // Clear cache to ensure the latest React/Vite code is fetched
  mainWindow.webContents.session.clearCache().then(() => {
    // Navigate directly to standard port 3000 served by Express (full stack)
    mainWindow.loadURL("http://localhost:3000");
  });

  mainWindow.once("ready-to-show", () => {
    mainWindow.show();
  });

  mainWindow.on("closed", () => {
    mainWindow = null;
  });

  // Build a clean, minimal menu suited for AEGIS Interface Console
  const template = [
    {
      label: "Process",
      submenu: [
        { label: "Toggle Developer Tools", role: "toggleDevTools" },
        { label: "Force Reload", accelerator: "CmdOrCtrl+Shift+R", role: "forceReload" },
        { label: "Reload", accelerator: "CmdOrCtrl+R", role: "reload" },
        { type: "separator" },
        { label: "Quit AEGIS Client", role: "quit" }
      ]
    },
    {
      label: "Edit",
      submenu: [
        { label: "Undo", role: "undo" },
        { label: "Redo", role: "redo" },
        { type: "separator" },
        { label: "Cut", role: "cut" },
        { label: "Copy", role: "copy" },
        { label: "Paste", role: "paste" },
        { label: "Select All", role: "selectAll" }
      ]
    }
  ];

  const menu = Menu.buildFromTemplate(template);
  Menu.setApplicationMenu(menu);
}

app.whenReady().then(() => {
  // Start express server and instantiate window trigger
  startExpressServer();

  app.on("activate", () => {
    if (BrowserWindow.getAllWindows().length === 0) {
      createWindow();
    }
  });
});

app.on("window-all-closed", () => {
  console.log("[Electron Main] Shutting down application and Express node processes...");
  if (serverProcess) {
    if (process.platform === "win32") {
      spawn("taskkill", ["/pid", serverProcess.pid, "/f", "/t"]);
    } else {
      serverProcess.kill("SIGTERM");
    }
  }
  if (process.platform !== "darwin") {
    app.quit();
  }
});
