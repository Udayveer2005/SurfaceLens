# SurfaceLens Web Dashboard

A modern, responsive, cyber-security focused web interface for visualizing API discovery findings and detecting Shadow APIs.

## Overview

The Web Dashboard is served directly by the SurfaceLens FastAPI backend at `/dashboard`. It connects to the REST API, providing real-time visibility into an organization's discovered API attack surface.

## Features

- **Dark-Mode UI**: Built with a sleek cybersecurity dark aesthetic using glassmorphism cards and high-contrast typography.
- **Hero / KPI Row**:
  - **Total Observed Endpoints**: Complete attack surface count.
  - **Shadow APIs (High Risk)**: Undocumented, active endpoints (flagged with pulsing red indicators).
  - **Legacy Versions**: Outdated `v1`/`v2` endpoints that remain live.
  - **Aligned Spec**: Endpoints validated against OpenAPI documentation.
  - **Spec Gaps**: Documented endpoints that returned 404 (unimplemented/stale docs).
- **Interactive Visualizations (Chart.js)**:
  - **Classification Doughnut**: Proportional breakdown of inventory vs shadow risks.
  - **Collector Agreement Bar Chart**: Compares findings from HTTP Probe, JavaScript Extractor, and Playwright Crawler across HTTP methods.
- **Interactive Findings Explorer**:
  - Instant search across paths and methods.
  - Category pill filter tabs (`All`, `Shadow`, `Legacy`, `Aligned`, `Gaps`).
  - Status badges (`200 OK`, `401 Unauthorized`, `404 Not Found`).
  - Multi-source badges (`⚡ Probe`, `📜 JS`, `🌐 Browser`).
  - Confidence percentage progress bar.
- **Evidence Inspector Drawer**:
  - Explains the exact classification verdict and risk explanation.
  - Displays discovery evidence for each collector.
  - Copyable `cURL` validation snippet to test endpoints directly.
- **One-Click Scan Launcher**:
  - Run scans against custom target URLs or the default Docker test target (`http://localhost:8000`).
  - Toggle specific collectors (Probe, JS Extractor, Playwright Crawler).
  - Animated live scanning progress banner and elapsed timer.

---

## How to Launch and View

1. **Start the API server**:
   ```bash
   python -m uvicorn surfacelens.backend.api:app --host 0.0.0.0 --port 8080
   ```

2. **Open in your web browser**:
   Navigate to:
   ```
   http://localhost:8080/dashboard
   ```

3. **Run a scan**:
   Click the **"Run New Scan"** button in the top right to start discovering endpoints against `http://localhost:8000` with `test-environment/api-target/openapi.yaml`.

---

## Design System & Accessibility

Following data visualization best practices:
- **Palette**:
  - Critical / Shadow: `#ef4444` (Rose-Red)
  - Warning / Legacy: `#f59e0b` (Amber)
  - Good / Aligned: `#10b981` (Emerald)
  - Info / Gaps: `#64748b` (Slate)
- **High Contrast**: Compliant with WCAG AA/AAA against dark `#0B0F19` background.
- **Secondary Encoding**: Color is never used alone; icons (`🔴`, `⚡`, `✅`, `ℹ️`) and text labels accompany all categories.
