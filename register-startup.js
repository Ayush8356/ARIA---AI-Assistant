import fs from "fs";
import path from "path";
import os from "os";
import { execSync } from "child_process";

const IS_WIN = process.platform === "win32";
const IS_MAC = process.platform === "darwin";

function setupAutostart() {
  console.log("====================================================");
  console.log("   PROJECT AEGIS: ELECTRON SYSTEM AUTOSTART SETUP   ");
  console.log("====================================================");

  const projectDir = process.cwd();

  if (IS_WIN) {
    try {
      const startupFolder = path.join(
        os.homedir(),
        "AppData",
        "Roaming",
        "Microsoft",
        "Windows",
        "Start Menu",
        "Programs",
        "Startup"
      );
      
      // We will create a transparent VBS script or a direct BAT script.
      // A batch file might pop up a command terminal, so we create a silent VBS launcher
      // pointing to start-aegis.bat to run Electron silently inside the background.
      
      const batPath = path.join(projectDir, "start-aegis.bat");
      const vbsPath = path.join(startupFolder, "AEGIS_Autostart.vbs");

      // Write batch starting file in workspace
      const batContent = `@echo off\ncd /d "${projectDir}"\nnpm run electron\n`;
      fs.writeFileSync(batPath, batContent);
      console.log(`[STATUS] Local Windows execution script created: ${batPath}`);

      // Write VBS runner into Startup folder to boot silently
      const vbsContent = `CreateObject("Wscript.Shell").Run """" & "${batPath}" & """", 0, False\n`;
      fs.writeFileSync(vbsPath, vbsContent);
      console.log(`[STATUS] Windows Startup system shortcut registered at:\n         ${vbsPath}`);
      console.log("\n[SUCCESS] Project AEGIS will now launch automatically on Windows startup!");
    } catch (err) {
      console.error("[ERROR] Failed to setup Windows Autostart shortcut:", err.message);
    }
  } else if (IS_MAC) {
    try {
      const launchAgentsDir = path.join(os.homedir(), "Library", "LaunchAgents");
      if (!fs.existsSync(launchAgentsDir)) {
        fs.mkdirSync(launchAgentsDir, { recursive: true });
      }

      const plistPath = path.join(launchAgentsDir, "com.aegis.autostart.plist");
      const shPath = path.join(projectDir, "start-aegis.sh");

      // Write shell script
      const shContent = `#!/bin/bash\ncd "${projectDir}"\nnpm run electron\n`;
      fs.writeFileSync(shPath, shContent);
      fs.chmodSync(shPath, "755");
      console.log(`[STATUS] Local macOS execution script created: ${shPath}`);

      // Create LaunchAgent property list
      const plistContent = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.aegis.autostart</string>
    <key>ProgramArguments</key>
    <array>
        <string>${shPath}</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <false/>
</dict>
</plist>\n`;

      fs.writeFileSync(plistPath, plistContent);
      console.log(`[STATUS] macOS LaunchAgent registered at:\n         ${plistPath}`);
      console.log("\n[SUCCESS] Project AEGIS will now launch automatically on macOS startup!");
    } catch (err) {
      console.error("[ERROR] Failed to setup macOS LaunchAgent:", err.message);
    }
  } else {
    console.log("[STATUS] Linux system detected. To enable autostart on XDG-compliant environments:");
    console.log("Create a desktop entry file inside '~/.config/autostart/aegis.desktop' with Exec execution scripts.");
  }
  console.log("====================================================\n");
}

setupAutostart();
