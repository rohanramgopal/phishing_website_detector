# 🚀 PhishingShield: Heuristic Phishing Detection & Intelligence Dashboard

PhishingShield is a professional-grade threat intelligence and security platform designed to analyze emails for phishing risks in real time. Combining a multi-vector heuristic analysis engine, an embedded URL threat detector, and a glassmorphic visualization interface, it provides instant threat assessments, category classifications, and deep investigations into email vectors.

---

## 🛡️ Technology Stack & Badges

![Java Version](https://img.shields.io/badge/Java-17+-orange?style=for-the-badge&logo=openjdk&logoColor=white)
![Spring Boot](https://img.shields.io/badge/Spring_Boot-3.1.0-brightgreen?style=for-the-badge&logo=springboot&logoColor=white)
![H2 Database](https://img.shields.io/badge/Database-H2_In--Memory-blue?style=for-the-badge&logo=databricks&logoColor=white)
![HTML5](https://img.shields.io/badge/HTML5-E34F26?style=for-the-badge&logo=html5&logoColor=white)
![CSS3](https://img.shields.io/badge/CSS3-1572B6?style=for-the-badge&logo=css3&logoColor=white)
![ChartJS](https://img.shields.io/badge/Chart.js-FF6384?style=for-the-badge&logo=chartdotjs&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-2496ED?style=for-the-badge&logo=docker&logoColor=white)

---

## 📐 System Architecture

Below is the execution flow and architectural relationship between the client frontend, controller endpoints, service layers, and the persistent H2 database.

```mermaid
graph TD
    %% Define Nodes
    subgraph Client [Client UI - Glassmorphic Interface]
        UI_Scan[Scanner Tab: Email Inputs]
        UI_History[History Tab: Database logs & sorting]
        UI_Analytics[Analytics Tab: Chart.js visual analytics]
    end

    subgraph Backend [Spring Boot Web Server]
        Controller[PhishingDetectionController]
        Analyzer[PhishingAnalyzerService]
        Repo[EmailAnalysisRepository]
    end

    subgraph DB [Persistence Layer]
        H2[H2 In-Memory Database]
    end

    %% Client Scan Flow
    UI_Scan -->|1. HTTP POST /api/phishing/analyze| Controller
    Controller -->|2. Invoke analyze| Analyzer
    Analyzer -->|3. Run heuristics & check URLs| Analyzer
    Analyzer -->|4. Return AnalysisResult| Controller
    Controller -->|5. Save EmailAnalysis| Repo
    Repo -->|6. Persist| H2
    Controller -->|7. Return JSON| UI_Scan

    %% Client Fetch History Flow
    UI_History -->|1. HTTP GET /api/phishing/history| Controller
    Controller -->|2. Query database| Repo
    Repo -->|3. Read| H2
    Controller -->|4. Return JSON array| UI_History

    %% Style Customizations
    style Client fill:#0f102c,stroke:#2a2a4a,stroke-width:2px,color:#fff
    style Backend fill:#1a1b41,stroke:#4a4e69,stroke-width:2px,color:#fff
    style DB fill:#1e355b,stroke:#3b82f6,stroke-width:2px,color:#fff
```

---

## ✨ Core Features

1. **Multi-Vector Threat Assessment**:
   - Heuristically scores emails based on sender domains, panic words ("immediate", "verify now", etc.), dangerous attachments (`.exe`, `.scr`, `.bat`), and links.
   - Outputs a numeric risk rating from `0` to `100` matched to five severity bands: `SAFE`, `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL`.

2. **Intelligent URL Extraction & Scanner**:
   - Uses regex extraction to detect all hyperlinks inside the email body.
   - Evaluates links against common malicious structures (e.g. insecure protocols like `http://`, domains spoofing standard brands like `paypa1`, IP-based URLs, and shortened redirects).

3. **Dynamic Category Classification**:
   - Categorizes parsed emails using keyword metrics into **Personal**, **Social**, **Updates**, or **Promotional**.

4. **Interactive Scan History & Filters**:
   - Persists scan history to an H2 database.
   - Supports sorting by **Date (Newest/Oldest)** and **Risk percentage (Highest/Lowest)**.
   - Filters history logs dynamically by category.

5. **Visual Intelligence Hub**:
   - Built-in analytics powered by **Chart.js** displaying metrics like Total Scanned, Average Score, Phishing Blocked, and Safe Ratio.
   - Dynamic charts mapping Risk Severity Split (Doughnut Chart), Categories (Bar Chart), and Threat Trends over time (Line Chart).

---

## 📁 Directory Structure

```text
phishing-dashboard/
├── src/
│   └── main/
│       ├── java/com/phishing/dashboard/
│       │   ├── controller/               # API endpoints & routing controllers
│       │   ├── model/                    # Entities, Request/Response payload models
│       │   ├── repository/               # H2 database access interfaces
│       │   ├── service/                  # Main Heuristics & URL scanning engine
│       │   └── PhishingDashboardApplication.java
│       └── resources/
│           ├── application.properties     # DB credentials & server setup properties
│           └── static/                   # Glassmorphism frontend files
│               ├── landing.html          # Portal home page
│               ├── login.html            # Session sign-in portal
│               ├── register.html         # User sign-up portal
│               └── dashboard.html        # Main threat intelligence terminal
├── pom.xml                               # Maven project configuration file
├── Dockerfile                            # Docker image setup
└── docker-compose.yml                    # Multi-container orchestration configurations
```

---

## 🛠️ Getting Started

### Prerequisites
- **Java JDK 17 or higher** installed.
- **Apache Maven** installed.
- **Docker** (optional, for container deployment).

---

### Step-by-Step Installation

#### 1. Build the Application
Use Maven to clean dependencies, compile source code, and package the executable JAR file:
```bash
mvn clean package
```

#### 2. Run the Application Local
Start the Spring Boot server directly:
```bash
java -jar target/dashboard-1.0.0.jar
```
The server will run on: **`http://localhost:8081`**

#### 3. Access H2 Database Terminal (Local Dev)
The application runs an H2 In-Memory Database that remains active as long as the server is running.
- **Console Address**: `http://localhost:8081/h2-console`
- **JDBC URL**: `jdbc:h2:mem:testdb`
- **User**: `SA`
- **Password**: *(Leave blank)*

---

### Running via Docker

Build and start the dashboard container using Docker Compose:
```bash
docker-compose up --build
```
This deploys the container and maps port `8081` to your host environment.

---

## 📱 API Reference

### 1. Analyze Email Content
- **Endpoint**: `POST /api/phishing/analyze`
- **Headers**: `Content-Type: application/json`
- **Request Payload**:
  ```json
  {
    "content": "Dear user, we detected unauthorized activity on your account. Please log in immediate to http://paypa1-security.com to verify your details.",
    "username": "admin"
  }
  ```
- **Response Payload**:
  ```json
  {
    "score": 70,
    "riskLevel": "HIGH",
    "report": "⚠️ Suspicious sender (PayPal-like)\n🚨 Panic phrase: 'immediate'\n🎭 Brand-spoofing domain: http://paypa1-security.com\n📊 Score: 70/100",
    "category": "Updates",
    "explanation": "This email is classified as Updates and receives a risk score of 70/100 because of the following triggers...",
    "detectedUrls": [
      {
        "url": "http://paypa1-security.com",
        "suspicious": true,
        "reason": "Insecure HTTP protocol. Domain spoofing (mimics standard brands)."
      }
    ],
    "safe": false
  }
  ```

### 2. Fetch Historical Logs
- **Endpoint**: `GET /api/phishing/history`
- **Parameters**: 
  - `sortBy` (Options: `date`, `score`)
  - `order` (Options: `asc`, `desc`)
- **Sample Request**:
  ```bash
  curl "http://localhost:8081/api/phishing/history?sortBy=score&order=desc"
  ```

---

## 🛡️ License
Distributed under the MIT License. See `LICENSE` for more information.