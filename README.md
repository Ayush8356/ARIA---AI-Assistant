# AEGIS - Advanced Electronic Guardian & Intelligent System

AEGIS is an AI-powered desktop & web companion, built using React, TypeScript, Vite, and Express, featuring an integrated multi-modal interface. 

---

## 🚀 How to Run on Your Laptop

### Prerequisites
- **Node.js**: Version 18 or higher (Download from [nodejs.org](https://nodejs.org/))
- **Git**: (Optional) For cloning the repository

---

### Step 1: Export / Download the Project
1. In **Google AI Studio**, click the **Settings** / **Export** menu in the upper right.
2. Select **Export to GitHub** or **Download ZIP**.
3. If downloaded as a ZIP file, extract it to a folder on your laptop (e.g., `~/Projects/AEGIS` or `C:\Projects\AEGIS`).
4. Open a Terminal / Command Prompt / PowerShell in that project directory.

---

### Step 2: Install Dependencies
Run the following command in your terminal:
```bash
npm install
```

---

### Step 3: Set Up Environment Variables
1. Copy `.env.example` to create a `.env` file:
   - **macOS / Linux:**
     ```bash
     cp .env.example .env
     ```
   - **Windows (PowerShell / CMD):**
     ```cmd
     copy .env.example .env
     ```
2. Open `.env` in your code editor and enter your **Gemini API Key**:
   ```env
   GEMINI_API_KEY=your_actual_gemini_api_key_here
   ```
   *(You can get a free Gemini API key from [Google AI Studio](https://aistudio.google.com/app/apikey)).*

---

### Step 4: Run the Application

You have two ways to run AEGIS on your laptop:

#### Option A: Web Browser Mode (Recommended for quick testing)
Run the development server:
```bash
npm run dev
```
Open your browser and navigate to:
👉 **`http://localhost:3000`**

---

#### Option B: Native Desktop Mode (Electron Window)
To launch AEGIS in its own standalone desktop window:
```bash
npm run electron
```

---

### Step 5: Production Build & Deployment (Optional)
To build a production bundle for hosting or distribution:
```bash
# Build the client & backend bundle
npm run build

# Start the compiled production server
npm run start
```

---

## 🛠 Features & Capabilities

- **Voice & Chat Assistant**: Multi-turn conversational intelligence powered by Gemini AI.
- **Dynamic HUD Widgets**: Integrated HUD tools including Music Player, Python Skillset, Career Suite, Browser Automation, and Orchestrator.
- **Responsive UI**: High-contrast, futuristic dark theme built with Tailwind CSS v4 and Motion animations.
- **Dual Runtime**: Runs seamlessly as a Web Application or as an Electron Desktop App.

---

## 📄 License
MIT

