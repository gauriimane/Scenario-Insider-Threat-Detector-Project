# Scenario-Based Insider Threat Detector

> An explainable, rule-based insider-threat detection and investigation prototype, evaluated against labelled synthetic data.

The **Scenario-Based Insider Threat Detector** is a Python project that reads CERT-style enterprise activity logs, turns them into one behaviour record per user per day, compares each user with their own history, applies 13 documented detection rules, and correlates the signals over time into **alert episodes**. Every alert comes with evidence, MITRE ATT&CK tags, triage guidance and false-positive caveats. Results are shown through Markdown case reports and an interactive Streamlit dashboard. The project also **measures itself** against ground-truth labels, so quality is judged by incidents caught, analyst workload and ranking quality, not only by how many alerts it produces.

> [!IMPORTANT]
> **Project boundary.** All results in this README come from a **synthetic demonstration dataset** in CERT r4.2 format. The pipeline has **not** been run on the real CERT r4.2 dataset, a live SIEM or a real organisation. The generator and the rules were written from the same public scenario descriptions, so the demo results show that the pipeline works and is testable. They are **not** a claim of real-world detection accuracy. Risk scores are heuristic decision-support signals. An alert is a lead for human review, never proof of malicious intent.

---

## Table of Contents

1. [Project overview](#1-project-overview)
2. [Results at a glance](#2-results-at-a-glance)
3. [Problem statement and objectives](#3-problem-statement-and-objectives)
4. [Scope and boundaries](#4-scope-and-boundaries)
5. [Key features](#5-key-features)
6. [Technology stack](#6-technology-stack)
7. [System architecture](#7-system-architecture)
8. [End-to-end workflow](#8-end-to-end-workflow)
9. [Implementation phases](#9-implementation-phases)
10. [Dataset description](#10-dataset-description)
11. [Processing methodology](#11-processing-methodology)
12. [Risk scoring method](#12-risk-scoring-method)
13. [Evaluation method and calculations](#13-evaluation-method-and-calculations)
14. [Observed results](#14-observed-results)
15. [What the evaluation revealed](#15-what-the-evaluation-revealed)
16. [Dashboard and reports](#16-dashboard-and-reports)
17. [Project structure](#17-project-structure)
18. [Installation and setup](#18-installation-and-setup)
19. [How to run the project](#19-how-to-run-the-project)
20. [Configuration reference](#20-configuration-reference)
21. [Testing and validation](#21-testing-and-validation)
22. [Limitations](#22-limitations)
23. [Future enhancements](#23-future-enhancements)
24. [Troubleshooting](#24-troubleshooting)
25. [Responsible use](#25-responsible-use)
26. [Conclusion](#26-conclusion)

---

## 1. Project overview

### 1.1 Purpose

A **Security Operations Center (SOC)** is the team that watches an organisation for attacks. Most attacks come from outside, but some come from **insiders**: employees who copy data to a USB drive before resigning, borrow a colleague's computer, or send company files to a personal address.

Insider activity is hard to spot because:

- Each individual action (a late logon, a USB connection, a web visit) looks normal on its own.
- What is normal differs from person to person. Five USB connections in a day is routine for one employee and alarming for another.
- The real signal is a **sequence** that unfolds over days or weeks: job searching, then late-night logons, then a USB spike, then a visit to a leak site.
- Analysts have limited time, so a long unranked list of events is not usable.

This project is an analyst-support tool that does three jobs:

| Job | What it means |
|---|---|
| **Learn what is normal** | Build a personal baseline for every user from their own earlier activity |
| **Connect the dots** | Combine weak signals from different log sources into one risk story over time |
| **Rank and explain** | Open a small number of alerts, each with the evidence and next steps for an analyst |

It does **not** decide that someone is malicious. It tells the analyst where to look first and why.

### 1.2 A simple example

This is a real alert from the demo run. On 23 April 2010 account `NTU0909` did three unusual things on the same day:

1. Logged on outside working hours (a new behaviour for this user).
2. Connected a removable drive for the first time ever.
3. Visited a leak / whistle-blowing website.

Read separately, these are three small events. Read together, they cover three stages of a possible insider sequence, so the risk score jumps straight over the alert threshold.

```mermaid
flowchart LR
    RAW["Three events, one account, one day<br/><br/>ITD-001 after-hours logon<br/>ITD-002 first-ever USB use<br/>ITD-006 leak-site visit"]
    PTS["Rule points<br/>10 + 25 + 40 = 75"]
    BON["Stage bonus<br/>3 different attack stages<br/>+20 points"]
    RISK["Risk score 95<br/>threshold is 60"]
    AL["ALERT-00009<br/>High severity<br/>queued for analyst review"]
    RAW --> PTS --> BON --> RISK --> AL
```

### 1.3 Project at a glance

| Item | Description |
|---|---|
| Project name | Scenario-Based Insider Threat Detector |
| Domain | Cybersecurity, insider-threat analytics, SOC operations |
| Main purpose | Detect, correlate and prioritise insider-risk behaviour with explanations |
| Python | 3.13 (development target); the tests also pass on Python 3.15 on Windows |
| Dashboard | Streamlit |
| Input | CERT r4.2-style logs: logon, device, file, email, HTTP, LDAP |
| Included demo data | Synthetic, 80 users, 240 days, 10 planted incidents |
| Main output | Ranked alert episodes with evidence and case reports |
| Reports | CSV, JSON and Markdown |
| Evaluation | Incident recall, time to detect, workload, ranking quality, per-rule diagnostics, Isolation Forest comparison |
| Quality assurance | 31 automated tests and a GitHub Actions workflow |
| Project type | Educational research prototype |

---

## 2. Results at a glance

Results of the commands in [How to run the project](#19-how-to-run-the-project) on the bundled synthetic dataset:

| Measure | Result |
|---|---:|
| Log events read (logon, device, file, email, HTTP) | 233,771 |
| User-day records built | 13,320 (80 users, 4 Jan to 31 Aug 2010) |
| Detection rules active | 13 |
| Alert episodes opened | 27 (about 0.8 per week) |
| Accounts alerted | 22 of 80 |
| Severity split | 6 Critical, 3 High, 18 Medium |
| **Planted incidents detected** | **10 of 10** |
| Alerts matching a planted incident | 10 of 27 (37.0% alert precision) |
| Account-ranking ROC-AUC / average precision | 0.922 / 0.853 |
| Precision@10 accounts | 1.00 |
| Isolation Forest at the same workload (22 accounts) | 9 of 10 incidents, ROC-AUC 0.866 |
| Pipeline run time | about 3 seconds |
| Automated tests | 31 passing (with Streamlit installed) |

> [!NOTE]
> The 10/10 result comes from a synthetic generator whose planted incidents match the rules' assumptions. It shows the pipeline logic works end to end. It does **not** show accuracy on real insiders. The weaker figures are reported on purpose: 17 of the 27 alerts do not match a planted incident, and day-level F1 is only 0.44. See [What the evaluation revealed](#15-what-the-evaluation-revealed) and [Limitations](#22-limitations).

---

## 3. Problem statement and objectives

SOC analysts review large volumes of activity logs. Reading events one at a time hides behaviour that unfolds over days or across systems, and a single global threshold misjudges both heavy-but-normal users and quiet users who suddenly change.

> **How can an explainable, rule-based workflow compare each user with their own history, combine signals from several log sources into an evolving risk story, give analysts a short ranked list with evidence, and let us check honestly how well it works?**

**Objectives**

1. Read CERT-style logon, device, file, email, HTTP and LDAP data, including very large files, without running out of memory.
2. Aggregate events into a consistent user-by-day representation.
3. Build individual baselines from earlier activity only.
4. Detect specific insider tactics with documented, explainable rules.
5. Score risk over time with decay, repeat dampening and multi-stage correlation.
6. Group daily signals into alert episodes with severity levels.
7. Generate case reports with evidence, timeline, context and next steps.
8. Provide a Streamlit dashboard for the alert queue and investigations.
9. Evaluate the results against ground truth, kept strictly separate from detection.
10. Document the method, results and limitations honestly.

---

## 4. Scope and boundaries

| Included | Not included |
|---|---|
| Offline processing of CERT-format log files | Live ingestion from a SIEM, EDR or log pipeline |
| Per-user baselines, 13 rules, risk scoring, alert episodes | Continuous monitoring of a production network |
| Configuration through a JSON override file | Automated containment, account lockout or any response action |
| CSV, JSON and Markdown outputs | Machine-learning detection (Isolation Forest is a comparison only) |
| Ground-truth evaluation with SOC-style metrics | Confirmation that an alert is real malicious activity |
| Streamlit dashboard and synthetic data generator | Authentication, access control, deployment hardening |
| Automated tests and a CI workflow | Validation on the real CERT dataset or real organisational logs |

---

## 5. Key features

| Feature | What it does | Why it matters |
|---|---|---|
| Chunked ingestion | Streams large CSVs and reduces them to daily counts | The roughly 14.5 GB HTTP log never has to fit in memory |
| User-day features | One row per user per day, enriched with role, department, supervisor | A consistent base for every rule |
| Personal baselines | Rolling mean, standard deviation and z-score over the previous 60 active days | "Unusual" means unusual for this person |
| 13 explainable rules | Each has a name, evidence text, ATT&CK tag, triage advice and false-positive notes | Analysts can see why an alert fired |
| Risk scoring | Weights, 7-day decay, repeat dampening, multi-stage bonus | Persistent weak signals cannot escalate alone, while a multi-stage story can |
| Alert episodes | Opens at the threshold, closes below 80% of it | One investigation per episode, not one per day |
| Case reports | Markdown report per alert with timeline and context | Reviewable outside the dashboard |
| Dashboard | Overview, queue, investigation, rule catalogue, evaluation | Easier exploration |
| Evaluation | Incident recall, time to detect, workload, ranking, per-rule diagnostics | Checks quality, not just alert volume |
| Alert budget | `--alerts-per-week N` picks a threshold for a target workload | Matches output to analyst capacity |
| Synthetic generator | Creates CERT-format data with planted incidents | Repeatable demo and tests without the real dataset |

---

## 6. Technology stack

| Technology | Use |
|---|---|
| Python | 3.13 is the development target; the tests also pass on Python 3.15 (Windows). Other versions are not guaranteed. |
| pandas, NumPy | Aggregation, features, baselines, risk calculations |
| scikit-learn | Isolation Forest comparison baseline |
| Streamlit | Interactive dashboard |
| Vega-Lite (via Streamlit) | Charts and the risk timeline |
| pytest | Automated unit, pipeline, view-model and chart-serialization tests (`requirements-dev.txt`) |
| GitHub Actions | Runs the tests and a pipeline smoke test on every push |
| Mermaid | Diagrams in this README |

---

## 7. System architecture

### 7.1 High-level architecture

```mermaid
flowchart TD
    A[("CERT-style logs<br/>logon, device, file,<br/>email, http, LDAP")] --> PIPE
    CFG[/"itd/config.py<br/>optional JSON override"/] --> PIPE

    subgraph PIPE["run_pipeline(): the detection core"]
        direction TB
        B["1. Chunked readers and daily aggregation<br/>io.py"] --> C["2. Features and identity context<br/>features.py"]
        C --> D["3. Personal baselines<br/>features.py"]
        D --> E["4. 13 explainable rules<br/>catalog.py"]
        E --> F["5. Risk scoring and decay<br/>risk.py"]
        F --> G["6. Alert episodes and severity<br/>risk.py"]
    end

    PIPE --> H["alerts.csv, daily_risk.csv,<br/>run_summary.json"]
    H --> I["7. Markdown case reports<br/>report.py"]
    H --> J["8. Streamlit dashboard<br/>dashboard/app.py"]
    H --> K["9. Evaluation<br/>evaluate.py"]
    L[("Answer key<br/>used for scoring only")] -.-> K
    K --> M["metrics.json, evaluation_report.md,<br/>incidents_eval.csv, per_detection.csv"]
```

`itd.pipeline.run_pipeline()` wires the detection stages together once. The command line and the dashboard read its outputs, so they cannot drift apart. The answer key is read only by `evaluate.py`, after alerts have been written.

### 7.2 Component responsibilities

| Component | File | Responsibility |
|---|---|---|
| Readers | `itd/io.py` | Finds source files, streams CSVs in chunks, aggregates to user-day counts, loads LDAP |
| Features | `itd/features.py` | Joins sources, derives PC ownership and job-site activity, computes personal baselines |
| Rule catalogue | `itd/catalog.py` | Defines the 13 rules, their weights, evidence text, ATT&CK tags and triage advice |
| Risk engine | `itd/risk.py` | Scores risk over time, segments alert episodes, picks a threshold for an alert budget |
| Reports | `itd/report.py` | Writes Markdown case reports |
| Controller | `itd/pipeline.py`, `itd/cli.py` | Runs every stage in order; command-line entry point |
| Evaluation | `itd/evaluate.py`, `itd/groundtruth.py` | Metrics, incident matching, Isolation Forest comparison, answer-key loading |
| Settings | `itd/config.py` | All tunable settings and the severity bands |
| Generator | `itd/synthetic.py` | Builds the synthetic CERT-format dataset and its answer key |
| Dashboard | `dashboard/app.py`, `dashboard/charts.py`, `itd/viewmodel.py` | Browser interface, chart specifications, data preparation |
| Tests | `tests/` | 31 automated checks |

### 7.3 Main processing flow

```mermaid
flowchart TD
    S(["Start: python -m itd run"]) --> L1["Load configuration"]
    L1 --> BQ{"logon.csv found?"}
    BQ -- "No" --> X1(["Stop with a clear error"])
    BQ -- "Yes" --> B["Read each source in chunks<br/>missing optional sources are logged"]
    B --> C["Aggregate to one row per user per day"]
    C --> D["Join LDAP context and PC ownership"]
    D --> E["Compute baselines from earlier days only"]
    E --> F["Apply the active rules"]
    F --> G["Score risk with decay and correlation"]
    G --> T{"Alert budget given?"}
    T -- "Yes" --> T1["Pick the lowest threshold within budget"]
    T -- "No" --> T2["Use the configured threshold"]
    T1 --> H["Segment alert episodes"]
    T2 --> H
    H --> I["Write CSV and JSON outputs"]
    I --> J["Write case reports"]
    J --> Z(["End"])
```

### 7.4 Execution sequence

```mermaid
sequenceDiagram
    autonumber
    actor Analyst
    participant CLI as itd (cli.py)
    participant Pipe as pipeline.py
    participant Mod as io, features, catalog, risk
    participant Eval as evaluate.py
    participant Out as Output folder

    Analyst->>CLI: python -m itd run
    CLI->>Pipe: run_pipeline(data_dir, config)
    Pipe->>Mod: read, aggregate, build baselines
    Pipe->>Mod: apply rules, score risk, segment alerts
    Mod-->>Pipe: alerts and daily risk
    Pipe->>Out: alerts.csv, daily_risk.csv, run_summary.json
    Pipe->>Out: case reports
    Analyst->>CLI: python -m itd evaluate
    CLI->>Eval: alerts and answer key
    Eval-->>Out: metrics.json and evaluation report
    Analyst->>Out: streamlit run dashboard/app.py
```

---

## 8. End-to-end workflow

| Step | Stage | What happens |
|---|---|---|
| 1 | **Load** | The pipeline reads the log files in chunks. Only `logon.csv` is required. |
| 2 | **Aggregate** | Events become daily counts per user: logons, after-hours logons, USB connections, files copied, emails, web hits on watch-listed domains. |
| 3 | **Enrich** | LDAP adds role, department and supervisor. PC ownership is derived from logon patterns, and shared lab PCs are identified. |
| 4 | **Baseline** | Each user gets a rolling baseline from their previous 60 active days. |
| 5 | **Detect** | The 13 rules flag behaviour that is new or far above the user's own norm. |
| 6 | **Score** | Rule hits become risk points. Risk decays, repeats count less, and a new attack stage adds a bonus. |
| 7 | **Alert** | An alert opens when risk reaches the threshold and closes when it falls below 80% of it. |
| 8 | **Report** | A case report and a CSV row describe every alert, with evidence and next steps. |
| 9 | **Evaluate** | After detection, alerts are compared with the answer key. |
| 10 | **Show** | The Streamlit dashboard presents the queue, timelines, evidence and evaluation. |

A day with no alert is not proof that nothing happened. The detector only sees the log sources it is given.

---

## 9. Implementation phases

The project is organised into the stages below. Phases 1–10 are implemented and tested against the included synthetic dataset. Phase 11 covers documentation and CI. Operational deployment and governance activities listed afterward are recommendations, not implemented code features.

```mermaid
flowchart TD
    subgraph BUILD["Build: phases 1 to 7"]
        direction LR
        P1["1 Data and<br/>environment"] --> P2["2 Ingestion"] --> P3["3 Features"] --> P4["4 Baselines"]
        P4 --> P5["5 Rules"] --> P6["6 Risk scoring"] --> P7["7 Alerts and<br/>case reports"]
    end
    subgraph MEASURE["Measure and present: phases 8 and 9"]
        direction LR
        P8["8 Evaluation"] --> P9["9 Dashboard"]
    end
    subgraph VERIFY["Verify and package: phases 10 and 11"]
        direction LR
        P10["10 Automated tests"] --> P11["11 Documentation<br/>and CI"]
    end
    BUILD --> MEASURE --> VERIFY
```

| Phase | Purpose | Main file | Outcome |
|---|---|---|---|
| 1. Data and environment | Define source formats and generate demo data | `itd/synthetic.py`, `requirements.txt` | 80 users, 240 days, 10 planted incidents |
| 2. Ingestion | Stream large CSVs and aggregate by user and day | `itd/io.py` | 233,771 events reduced to daily counts |
| 3. Features | Join sources, add LDAP context, PC ownership, job-site activity | `itd/features.py` | 13,320 user-day records |
| 4. Baselines | Personal rolling baselines from earlier days only | `itd/features.py` | Mean, z-score and prior rate for 12 metrics |
| 5. Rules | Explainable detections with evidence and triage advice | `itd/catalog.py` | 13 rules |
| 6. Risk scoring | Weights, decay, repeat dampening, stage correlation | `itd/risk.py` | Risk trajectory for every user |
| 7. Alerts and case reports | Episodes, severity, Markdown reports | `itd/risk.py`, `itd/report.py` | 27 alert episodes; up to 25 Markdown reports are written by default (`--max-reports` controls the cap) |
| 8. Evaluation | Score against ground truth, compare with Isolation Forest | `itd/evaluate.py` | JSON, Markdown and CSV results |
| 9. Dashboard | Visual interface for alerts and evaluation | `dashboard/app.py` | 6 tabs |
| 10. Automated tests | Verify logic, labels separation and chart serialisation | `tests/` | 31 tests |
| 11. Documentation and CI | Explain the method and automate the checks | `docs/`, `.github/workflows/`, README | 4 reference documents, a Windows quick start and a CI workflow |

### Recommended operational steps (not implemented)

Before any use beyond a demo, an organisation would also need to do the following. These are process recommendations, not features of the code:

1. Obtain authorisation to process the logs and set retention and access rules.
2. Validate the rules and ATT&CK mappings on an approved, representative dataset.
3. Review false positives with the SOC and data owners, and add allow-lists for approved activity.
4. Define escalation and incident-response procedures, with human review before any action affecting an employee.
5. Monitor runtime, alert volume and baseline drift, and version the configuration.

---

## 10. Dataset description

### 10.1 Included synthetic dataset

The repository includes a small synthetic dataset in CERT r4.2 format, generated by `python -m itd synth` (seed 7).

| File | Rows | Description |
|---|---:|---|
| `data/synthetic/r4.2/logon.csv` | 27,070 | Logon and logoff events |
| `data/synthetic/r4.2/device.csv` | 6,506 | Removable-drive connect and disconnect events |
| `data/synthetic/r4.2/file.csv` | 7,196 | File activity, including copies to removable media |
| `data/synthetic/r4.2/email.csv` | 53,730 | Email metadata: recipients, attachments, size |
| `data/synthetic/r4.2/http.csv` | 139,269 | Web visits with a page-content field |
| `data/synthetic/r4.2/LDAP/*.csv` | monthly | Role, department, supervisor |
| `data/synthetic/answers/` | 10 incidents | Answer key, used by `evaluate` only |

The data covers 80 users from 4 January to 31 August 2010. Event identifiers look like `{S0157158}`, which is how the project recognises synthetic data (real CERT identifiers have a different format).

### 10.2 Planted incidents

The generator plants 10 incidents across the three public CERT r4.2 scenarios:

| Scenario | Behaviour | Incidents |
|---|---|---:|
| 1 | After-hours logons, removable-drive use, then upload to a leak site | 4 |
| 2 | Job searching, then a sharp increase in removable-drive use and file copying | 3 |
| 3 | A system administrator researches a keylogger, uses the supervisor's PC and sends a mass email | 3 |

Scenario 3 involves a second account (the supervisor), so the 10 incidents involve 13 accounts in total.

> [!WARNING]
> **No label leakage.** The answer key is loaded only by `python -m itd evaluate`, after detection has finished. It is kept in a separate folder from the detector input.

### 10.3 Real CERT r4.2 dataset

The real dataset is **not included and not yet validated**. It must be obtained from the official SEI/CERT source under its own terms and must not be redistributed. See [Using the real dataset](#using-the-real-cert-r42-dataset) in section 19 and [docs/DATA.md](docs/DATA.md) for the expected layout and column list. The project intentionally does not use `psychometric.csv`.

---

## 11. Processing methodology

### 11.1 Ingestion and aggregation

`io.py` locates each source file and reads it in chunks (500,000 rows by default, 250,000 for HTTP). Each chunk is reduced to counts per user and day, so memory use stays low. `logon.csv` is required. If another source is missing, a warning is logged and the rules that depend on it are switched off. Loaded sources are recorded in `run_summary.json`.

### 11.2 User-day features

`features.py` outer-joins the source aggregates into one row per user per day, then adds:

- **Identity context** from LDAP: role, department, supervisor and whether the account is privileged (role `ITAdmin`).
- **PC ownership.** A PC's owner is the user who logs on to it most. A PC used by 5 or more users is treated as a shared lab machine and ignored by the "other user's PC" rule. Ownership is computed over the whole period, like asset-inventory data.
- **Job-site activity** as a rolling 7-day count.

### 11.3 Personal baselines

For 12 metrics, each user gets baseline columns built only from **earlier** days (`shift(1)` before the rolling calculation), so a spike cannot hide by raising its own baseline:

| Column | Meaning |
|---|---|
| `metric__mean` | Rolling mean over the previous 60 active days (needs at least 10 days) |
| `metric__prior_sum` | Total of the metric over all earlier days |
| `metric__prior_rate` | Average per earlier active day (near 0 means "never done this") |
| `metric__z` | How many standard deviations today is above the user's mean |
| `n_prior` | Number of earlier active days (history length) |

$$z = \frac{x_{\text{today}} - \mu_{\text{prior 60 days}}}{\max(\sigma_{\text{prior 60 days}},\ 1)}$$

The standard-deviation floor of 1 stops rarely-active metrics from producing huge z-scores.

### 11.4 Detection rules

Baseline rules stay silent until a user has **20** prior active days. Most rules fire when behaviour is **new** or **elevated**, with a minimum absolute value so tiny changes are ignored:

```mermaid
flowchart TD
    S(["One user-day and one metric"]) --> H{"At least 20 prior<br/>active days?"}
    H -- "No" --> N(["Rule stays silent"])
    H -- "Yes" --> M{"Today's value at or above<br/>the rule's minimum?"}
    M -- "No" --> N
    M -- "Yes" --> NEW{"New behaviour?<br/>prior rate below 0.02 per day"}
    NEW -- "Yes" --> F(["Rule fires"])
    NEW -- "No" --> EL{"Elevated?<br/>z-score at or above 3"}
    EL -- "Yes" --> F
    EL -- "No" --> N
```

| ID | Fires when | Needs |
|---|---|---|
| ITD-001 | At least 1 after-hours logon (outside 07:00 to 18:00), new or elevated | logon |
| ITD-002 | First removable-drive connection after a drive-free history | device |
| ITD-003 | At least 2 drive connections and z at least 3, for a user with drive history | device |
| ITD-004 | At least 5 files copied to removable media and z at least 3 | file |
| ITD-005 | An executable file copied to removable media, new or elevated | file |
| ITD-006 | Visit to a leak / whistle-blowing domain, new or elevated | http |
| ITD-007 | Visit to a file-sharing / cloud-storage domain, new or elevated | http |
| ITD-008 | At least 3 job-search page views in 7 days and z at least 3 | http |
| ITD-009 | Logon to another employee's dedicated PC, new or elevated (shared PCs excluded) | logon |
| ITD-010 | Logon to the user's supervisor's dedicated PC, new or elevated | logon, LDAP |
| ITD-011 | Keylogger / surveillance-tool keywords in a URL or page content, new or elevated | http |
| ITD-012 | Email to at least 5 recipients and z at least 3 | email |
| ITD-013 | Email with attachments to an external address, new or elevated | email |

Weights, ATT&CK tags, triage guidance and known false positives for every rule are in [docs/DETECTIONS.md](docs/DETECTIONS.md) (generated from the code with `python -m itd catalog --full`). The ATT&CK mappings are analyst judgement and should be verified at [attack.mitre.org](https://attack.mitre.org) before quoting.

### 11.5 Alert episodes

An alert is a **state machine per user**, so one investigation covers a whole episode instead of one alert per day:

```mermaid
stateDiagram-v2
    [*] --> Quiet
    Quiet --> Alerting: risk reaches 60
    Alerting --> Alerting: risk stays at or above 48
    Alerting --> Quiet: risk falls below 48
```

The alert record keeps the first and last day, number of active days, peak risk and day, severity, every rule that fired, the attack stages and techniques seen, and the evidence text from each rule's first hit.

---

## 12. Risk scoring method

```mermaid
flowchart LR
    R["Rule hits<br/>on a user-day"] --> W["Base weights<br/>10 to 40 points each"]
    W --> D{"Same rule fired<br/>in the last 3 days?"}
    D -- "Yes" --> D1["Counts at 25%"]
    D -- "No" --> D2["Counts at 100%"]
    D1 --> M["Privileged account?<br/>multiply by 1.2"]
    D2 --> M
    M --> B{"New attack stage in<br/>the last 14 days?"}
    B -- "Yes" --> B1["Add bonus<br/>10 per extra stage, max 30"]
    B -- "No" --> B2["No bonus"]
    B1 --> T["Add to running risk"]
    B2 --> T
    T --> X["Risk decays daily<br/>7-day half-life"]
    X --> A{"Risk at or above<br/>threshold 60?"}
    A -- "Yes" --> AL["Alert episode"]
```

**Daily update.** Let $r_t$ be a user's risk after day $t$, $\Delta$ the number of days since the previous active day, and $P_t$ the points added on day $t$:

$$r_t = r_{t-1} \cdot 2^{-\Delta / 7} + P_t$$

**Points added on a day with fired rules $F$:**

$$P_t = m \sum_{i \in F} w_i\,c_i \;+\; B_t, \qquad c_i = \begin{cases} 0.25 & \text{rule } i \text{ fired within the last 3 days} \\ 1 & \text{otherwise} \end{cases}$$

where $m = 1.2$ for privileged (ITAdmin) accounts and $1$ otherwise. The stage bonus $B_t = \min(30,\ 10 \times (k - 1))$ applies only when the day brings an attack stage that was not already active in the last 14 days, where $k$ is the number of distinct stages now active. Otherwise $B_t = 0$.

| Setting | Default |
|---|---|
| Risk half-life | 7 days |
| Repeat window / repeat factor | 3 days / 25% |
| Correlation window | 14 days |
| Stage bonus | 10 points per extra stage, capped at 30 |
| Privileged multiplier | 1.2 |
| Alert threshold | 60 points |
| Alert closes below | 80% of the threshold (48 points) |

**Attack stages used for correlation:** Pre-departure Indicator, Unusual Access, Credential Misuse, Tool Acquisition, Data Staging, Exfiltration, Communication Anomaly.

| Severity | Peak risk | At default threshold |
|---|---|---:|
| Info | below 0.5 × threshold | below 30 |
| Low | 0.5 × threshold | 30 |
| Medium | 1.0 × threshold | 60 |
| High | 1.5 × threshold | 90 |
| Critical | 2.0 × threshold | 120 |

**Worked example (a real account from the run).** `NTU0909`, 23 April 2010: rules ITD-001 (10), ITD-002 (25) and ITD-006 (40) fire. They belong to three different stages (Unusual Access, Data Staging, Exfiltration), none seen before.

$$P = (10 + 25 + 40) + \min(30,\ 10 \times (3 - 1)) = 75 + 20 = 95$$

Risk is 95, so a **High** alert opens. On 24 April, ITD-001 and ITD-006 fire again within 3 days, so they count at 25%, and no new stage appears:

$$r = 95 \cdot 2^{-1/7} + 0.25\,(10 + 40) = 86.04 + 12.5 = 98.54$$

The privileged multiplier is visible on administrator `RRI0717` (4 May 2010): rules ITD-005 (30), ITD-010 (35) and ITD-011 (35) give $1.2 \times 100 = 120$, plus a 10-point bonus for two stages, plus 2.08 of decayed earlier risk, for a score of 132.08.

These are analyst-chosen heuristics, **not probabilities** that a user is malicious.

### Alert budget mode

With `--alerts-per-week N`, the pipeline tries thresholds from 30 to 200 in steps of 5 and picks the lowest one whose alert volume stays within N alerts per week. Use it to match output to analyst capacity, and record the chosen value.

---

## 13. Evaluation method and calculations

`python -m itd evaluate` loads the answer key after detection and scores the alerts.

**Incident matching.** An incident is *detected* when an alert on an involved account overlaps the incident window, extended by a 3-day grace period.

**Incident recall and time to detect**

$$\text{Recall} = \frac{\text{incidents detected}}{\text{incidents total}} = \frac{10}{10} = 100\%$$

Time to detect is the number of days from the first malicious activity to the first matching alert.

**Alert workload and precision.** The evaluation period is 240 days, which is 34.3 weeks:

$$\text{Alerts per week} = \frac{27}{34.3} = 0.79 \qquad \text{Alert precision} = \frac{\text{alerts matching an incident}}{\text{alerts opened}} = \frac{10}{27} = 37.0\%$$

**Account ranking.** Accounts are ranked by their maximum risk score. 13 of the 80 accounts are involved in incidents (base rate 16.25%). The evaluation reports ROC-AUC, average precision, Precision@K and R-precision, where

$$\text{R-precision} = \frac{\text{involved accounts in the top } R}{R}, \quad R = 13 \ \Rightarrow\ \frac{10}{13} = 0.769$$

**Day-level overlap.** A flagged user-day is *true* if it falls on a labelled malicious day.

$$\text{Precision} = \frac{TP}{TP + FP} = \frac{55}{55 + 104} = 34.6\% \quad \text{Recall} = \frac{TP}{TP + FN} = \frac{55}{55 + 37} = 59.8\% \quad F_1 = \frac{2PR}{P + R} = 43.8\%$$

Day-level numbers are shown for transparency. They understate SOC value because an alert episode covers several days and a useful alert may start a day or two before the labelled activity.

**Isolation Forest comparison.** With `--baseline`, an Isolation Forest is trained on the same user-day features and given the same workload (the same number of accounts, 22). It is a generic anomaly baseline, not a tuned competitor.

**Per-rule diagnostics.** For each rule: how often it fired, how many of those days were labelled incident days, its precision and its lift over the base rate. This is a diagnostic tool and must not be used to tune thresholds on a small dataset.

---

## 14. Observed results

Counts and scores are deterministic for the seeded synthetic data. Run time varies between machines.

### 14.1 Processing

| Metric | Result |
|---|---:|
| Users / user-day records | 80 / 13,320 |
| Date range | 2010-01-04 to 2010-08-31 |
| Rules active | 13 (all sources present) |
| Rule hits (all rules, all days) | 363 |
| Alert episodes | 27 |
| Accounts alerted | 22 |
| Case reports written | 25 (default cap; all 27 alerts are in `alerts.csv`) |
| Alert length (active days) | median 5, range 1 to 15 |
| Peak risk | mean 88.4, range 60.0 to 133.4 |
| Pipeline time | about 3 seconds |

### 14.2 Severity distribution

| Severity | Alerts |
|---|---:|
| Critical | 6 |
| High | 3 |
| Medium | 18 |
| Low / Info | 0 (alerts open only at Medium or above) |
| **Total** | **27** |

### 14.3 Incident-level results

| Measure | Result |
|---|---:|
| Incidents detected | 10 of 10 |
| Scenario 1 / 2 / 3 recall | 4 of 4 / 3 of 3 / 3 of 3 |
| Median days to detect | 0 |
| Mean days to detect | 5.3 |
| Detected within 1 day | 7 of 10 (70%) |

| Scenario | Days to detect (per incident) |
|---|---|
| 1 | 0, 0, 0, 0 |
| 2 | 20, 15, 18 |
| 3 | 0, 0, 0 |

### 14.4 Alert workload and ranking quality

| Metric | Result |
|---|---:|
| Alerts per week | 0.79 |
| Alerts matching an incident / not matching | 10 / 17 |
| Alert precision | 37.0% |
| Accounts alerted | 22 of 80 |
| ROC-AUC | 0.922 |
| Average precision | 0.853 |
| Precision@10 / @25 / @50 | 1.00 / 0.44 / 0.26 |
| R-precision | 0.769 |
| Day-level precision / recall / F1 | 34.6% / 59.8% / 43.8% |

### 14.5 Comparison with Isolation Forest

| Measure | Rules (this project) | Isolation Forest |
|---|---:|---:|
| Incidents caught at the same workload (22 accounts) | 10 of 10 | 9 of 10 |
| ROC-AUC | 0.922 | 0.866 |
| Average precision | 0.853 | 0.745 |
| Precision@10 | 1.00 | 0.80 |
| R-precision | 0.769 | 0.692 |

The rule-based approach scores higher here, but the synthetic data was built around the same scenarios as the rules, which favours them. This comparison is a sanity check, not a benchmark.

### 14.6 Per-rule diagnostics

| Rule | Name | Fires | On incident days | Precision | Incidents touched |
|---|---|---:|---:|---:|---:|
| ITD-001 | After-hours logon | 33 | 11 | 33.3% | 5 |
| ITD-002 | First-ever removable-drive use | 4 | 4 | 100% | 4 |
| ITD-003 | Removable-drive usage spike | 29 | 16 | 55.2% | 3 |
| ITD-004 | File-copy-to-removable spike | 148 | 27 | 18.2% | 7 |
| ITD-005 | Executable copied to removable media | 40 | 2 | 5.0% | 2 |
| ITD-006 | Leak / whistle-blowing site | 10 | 10 | 100% | 4 |
| ITD-007 | File-sharing / cloud-storage site | 0 | 0 | n/a | 0 |
| ITD-008 | Job-search surge | 23 | 21 | 91.3% | 3 |
| ITD-009 | Another user's dedicated PC | 26 | 0 | 0% | 0 |
| ITD-010 | Supervisor's PC | 6 | 6 | 100% | 3 |
| ITD-011 | Keylogger / surveillance research | 3 | 3 | 100% | 3 |
| ITD-012 | Mass-email spike | 20 | 0 | 0% | 0 |
| ITD-013 | External email with attachments | 21 | 0 | 0% | 0 |

---

## 15. What the evaluation revealed

Reporting only the headline would have hidden several useful findings. The evaluation shows where the design is strong and where it is not.

1. **Strong rules are specific ones.** ITD-002, ITD-006, ITD-010 and ITD-011 fire rarely and only on incident days. Combined with the low-weight but frequent ITD-001 and ITD-008, they let the multi-stage bonus lift real stories above the threshold.
2. **Some rules are noisy.** ITD-004 (file-copy spike) fired 148 times with 18% precision, and ITD-005 (executable copied) fired 40 times with 5% precision. The repeat dampening and the weights keep them from raising alerts alone, but they are candidates for tighter conditions.
3. **Four rules added nothing in this demo.** ITD-009, ITD-012 and ITD-013 fired 26, 20 and 21 times but never on an incident day, so they behave as background noise on this data. ITD-007 never fired, so it is untested. The generator may simply not produce these behaviours, so this does not prove the rules are poor, and the weights were deliberately kept low.
4. **Alert precision is modest.** 17 of 27 alerts do not match a planted incident, spread across 14 accounts. That is the cost of alerting on a threshold of 60 with background noise present. A higher threshold or the alert budget would trade some recall for fewer alerts.
5. **Slow-burn incidents are caught late.** Scenario 1 and 3 incidents are caught on the first day, but scenario 2 (job search, then gradual USB theft) was caught 15 to 20 days into the incident window. This is consistent with the low weight of the early job-search signal, so the alert only opens once the drive and file-copy activity arrives.
6. **Ranking is better than alerting.** The ranking by maximum risk (ROC-AUC 0.922, Precision@10 of 1.00) is stronger than the thresholded alert list, which suggests the queue order is more reliable than the single cut-off.

**Honest caveat.** The 100% incident recall is partly a property of the synthetic data. Treat it as evidence that the pipeline works, and rely on the real CERT dataset for any claim about detection quality.

---

## 16. Dashboard and reports

```mermaid
flowchart TD
    D["Streamlit dashboard<br/>dashboard/app.py"] --> T1["Overview<br/>weekly volume, severity donut,<br/>top accounts, rule heatmap"]
    D --> T2["Alert queue<br/>filter by severity, rule and stage,<br/>sortable table"]
    D --> T3["Investigation<br/>risk timeline, evidence table,<br/>full case report"]
    D --> T4["Detection catalog<br/>rule definitions, weights, stages"]
    D --> T5["Evaluation<br/>metrics and charts"]
    D --> T6["About<br/>method, limitations, context"]
    SB["Sidebar<br/>results folder, run details,<br/>severity bands"] --> D
```

```bash
streamlit run dashboard/app.py
```

The dashboard reads an output folder written by the pipeline (default `output`). To view another run, enter its path in the sidebar. It needs at least `alerts.csv`, `daily_risk.csv` and `run_summary.json`.

| Tab | Content |
|---|---|
| Overview | Run summary, weekly alert volume, severity donut, accounts to review first, firing tactics and a rule-by-account heatmap |
| Alert queue | Filterable and sortable alert episodes |
| Investigation | An account's risk timeline with rule hits, the evidence table, and the full Markdown case report |
| Detection catalog | All 13 rules with weight, stage, ATT&CK tag and triage advice |
| Evaluation | Metrics and charts, when an evaluation has been run |
| About | Method, limitations and project context |

**Case report contents.** Each Markdown report includes the account, role, department and supervisor; the headline and attack stages seen; a table of rules fired with ATT&CK tags and evidence text; a 7-day timeline before the alert; how unusual the behaviour is against the user's own history; recommended next steps; and false-positive caveats.

**Generated files**

| Output | Location |
|---|---|
| Alert episodes | `output/alerts.csv` |
| Daily risk timeline | `output/daily_risk.csv` |
| Rule catalogue for the run | `output/detection_catalog.csv` |
| Run metadata and configuration | `output/run_summary.json` |
| Case reports | `output/case_reports/ALERT-xxxxx_USER.md` |
| Feature table | `output/interim/features.csv` |
| Evaluation results | `output/evaluation/metrics.json`, `evaluation_report.md`, `incidents_eval.csv`, `per_detection.csv` |

The sample results committed in `output/` come from the synthetic demo. Treat outputs from real data as sensitive security information.

---

## 17. Project structure

```text
scenario-insider-threat-detector/
├── .github/workflows/tests.yml    # CI: pytest and a pipeline smoke test
├── itd/                           # Core Python package
│   ├── cli.py                     # Command-line interface
│   ├── config.py                  # Detection and scoring configuration
│   ├── io.py                      # Source discovery, ingestion, aggregation
│   ├── features.py                # Feature engineering and baselines
│   ├── catalog.py                 # The 13 detection rules
│   ├── risk.py                    # Risk scoring and alert episodes
│   ├── pipeline.py                # End-to-end orchestration
│   ├── report.py                  # Markdown case reports
│   ├── evaluate.py                # Evaluation metrics and Isolation Forest baseline
│   ├── groundtruth.py             # Answer-key loading (evaluation only)
│   ├── synthetic.py               # Synthetic data generator
│   └── viewmodel.py               # Dashboard data preparation
├── dashboard/
│   ├── app.py                     # Streamlit application
│   └── charts.py                  # JSON-safe Vega-Lite chart specifications
├── data/
│   ├── raw/                       # Place licensed real data here (git-ignored)
│   └── synthetic/                 # Included demo dataset (r4.2/) and answer key (answers/)
├── output/                        # Sample results from the demo run
├── docs/                          # DATA, DETECTIONS, METHODOLOGY, VALIDATION
├── tests/                         # 31 automated tests
├── requirements.txt               # Runtime dependencies
├── requirements-dev.txt           # Plus pytest
├── START_HERE_WINDOWS.md          # Short Windows quick start
└── LICENSE
```

---

## 18. Installation and setup

Recommended environment: Python 3.13, the version `requirements.txt` was developed against (the tests also pass on Python 3.15 on Windows). Dependency compatibility can vary by platform, so run the tests after installation. Run all commands from the project root, the folder containing `README.md`.

**Windows PowerShell**

```powershell
python -m venv .venv
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements-dev.txt
```

**macOS / Linux**

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements-dev.txt
```

`requirements-dev.txt` includes the runtime requirements plus pytest. Verify the installation:

```bash
python -m itd --help
python -m pytest -q
```

---

## 19. How to run the project

| Goal | Command |
|---|---|
| Run detection on the demo data | `python -m itd run --data-dir data/synthetic/r4.2 --out-dir output` |
| Evaluate against the synthetic answer key | `python -m itd evaluate --answers-dir data/synthetic/answers --out-dir output --baseline` |
| Regenerate the synthetic data | `python -m itd synth --out-dir data/synthetic --users 80 --days 240 --seed 7` |
| Choose a threshold for a workload | `python -m itd run --data-dir data/synthetic/r4.2 --out-dir output --alerts-per-week 1` |
| Print the rule catalogue | `python -m itd catalog` (also `--markdown` or `--full`) |
| Open the dashboard | `streamlit run dashboard/app.py` |
| Run the tests | `python -m pytest -q` |

Recommended order for a full demo run:

```mermaid
flowchart TD
    A["Create and activate the virtual environment"] --> B["Install requirements-dev.txt"]
    B --> C["python -m itd run"]
    C --> D["python -m itd evaluate --baseline"]
    D --> E["streamlit run dashboard/app.py"]
    E --> F["Review alerts, case reports and evaluation"]
    B -.-> T["Optional: python -m pytest -q"]
    C -.-> U["Optional: python -m itd run with --alerts-per-week"]
```

### Using the real CERT r4.2 dataset

1. Download the CERT Insider Threat Dataset r4.2 from the official SEI/CERT source and follow its terms. **Do not commit or redistribute the dataset or its answer key.**
2. Arrange the files (the `data/raw/` folder is git-ignored):

   ```text
   data/raw/
   ├── r4.2/
   │   ├── logon.csv  device.csv  file.csv  email.csv  http.csv
   │   └── LDAP/2009-12.csv  2010-01.csv  ...
   └── answers/
       ├── insiders.csv
       └── r4.2-1/  r4.2-2/  r4.2-3/
   ```

3. Run detection, then evaluation:

   ```bash
   python -m itd run --data-dir data/raw/r4.2 --out-dir output/cert_r42
   python -m itd evaluate --answers-dir data/raw/answers --out-dir output/cert_r42 --baseline
   ```

4. To save time, add `--no-http-content` to the `run` command. It skips the page-content scan and may miss indicators that depend on page text.

The HTTP file is about 14.5 GB. It is read in chunks, but expect a long run. Memory use and runtime depend on your hardware and are not benchmarked here. Keep the real-data outputs out of version control.

### Command-line options

| Option | Command | Purpose |
|---|---|---|
| `--data-dir` | `run` | Folder with the CERT-style input files (required) |
| `--out-dir` | `synth`, `run`, `evaluate` | Destination folder |
| `--config` | `run`, `evaluate` | JSON file overriding any setting in `itd/config.py` |
| `--alerts-per-week N` | `run` | Pick a threshold for a target alert workload |
| `--max-reports N` | `run` | Maximum number of case reports (default 25) |
| `--no-http-content` | `run` | Skip HTTP page-content scanning |
| `--no-features` | `run` | Do not save `interim/features.csv` |
| `--answers-dir` | `evaluate` | Folder containing `insiders.csv` (required) |
| `--baseline` | `evaluate` | Include the Isolation Forest comparison |
| `--users`, `--days`, `--seed` | `synth` | Generator controls |
| `-v`, `--verbose` | all | Detailed logging |

---

## 20. Configuration reference

All defaults live in `itd/config.py`. To change them, write a JSON file with **only** the keys to override and pass it with `--config`. Unknown keys are rejected with an error. Keep the file alongside the results of any experiment.

```json
{ "alert_threshold": 80, "z_threshold": 3.5 }
```

| Key | Default | Meaning |
|---|---|---|
| `work_start_hour` / `work_end_hour` | 7 / 18 | Logons outside this range are "after hours" |
| `internal_email_domains` | `("dtaa.com",)` | Domains treated as internal email |
| `privileged_roles` | `("ITAdmin",)` | LDAP roles that receive the risk multiplier |
| `shared_pc_min_users` | 5 | A PC used by this many users is a shared lab machine |
| `leak_site_domains` | wikileaks.org, cryptome.org | Watch-list for ITD-006 |
| `file_sharing_domains` | dropbox.com, mediafire.com, ... | Watch-list for ITD-007 |
| `job_url_regex` / `job_content_terms` | see file | Job-search detection for ITD-008 |
| `tool_keywords` | keylog, keystroke | Keywords for ITD-011 |
| `executable_extensions` | exe, dll, msi, bat, ... | File types for ITD-005 |
| `use_http_content` | `true` | Scan HTTP page content (slower, finds more) |
| `baseline_window` | 60 | Prior active days in the rolling baseline |
| `baseline_min_obs` | 10 | Minimum days before a rolling mean exists |
| `min_history` | 20 | Baseline rules stay silent until this many prior days |
| `z_threshold` | 3.0 | "Elevated" means at least this many standard deviations |
| `z_std_floor` | 1.0 | Floor on the standard deviation |
| `new_behavior_rate` | 0.02 | "New" means a prior rate below this per active day |
| `min_device_spike` / `min_file_copy_spike` | 2 / 5 | Minimum counts for ITD-003 and ITD-004 |
| `min_job_hits_7d` / `min_mass_email_recipients` | 3 / 5 | Minimums for ITD-008 and ITD-012 |
| `risk_half_life_days` | 7.0 | Risk decay half-life |
| `repeat_window_days` / `repeat_factor` | 3 / 0.25 | Repeat dampening |
| `correlation_window_days` | 14 | Window for counting distinct attack stages |
| `correlation_step` / `correlation_cap` | 10 / 30 | Stage bonus per extra stage and its cap |
| `privileged_multiplier` | 1.2 | Risk multiplier for privileged accounts |
| `alert_threshold` | 60 | Risk needed to open an alert |
| `alert_clear_ratio` | 0.8 | An alert closes below threshold × ratio |
| `eval_grace_days` | 3 | Grace period for incident matching |
| `chunk_rows` / `http_chunk_rows` | 500,000 / 250,000 | Rows per chunk when reading |

> The default threshold of 60 was chosen while checking the synthetic demo, not the real dataset. Re-select it with `--alerts-per-week` when using other data.

---

## 21. Testing and validation

```bash
python -m pytest -q        # 31 tests
```

| Area | Test file | What is verified |
|---|---|---|
| Configuration and I/O | `tests/test_config_io.py` | Config round-trip and unknown keys, severity bands, off-hours logons and bad dates, device, file and email aggregation, look-alike domains not matching watch-lists |
| Pipeline | `tests/test_pipeline.py` | Output files and schema, alert-to-daily linking, case reports, planted incidents caught, **detector never reads the answer key**, missing sources disable rules, alert budget lowers volume, catalogue integrity, CLI end to end, `docs/DETECTIONS.md` stays in sync with the code |
| Risk logic | `tests/test_risk.py` | Half-life decay, repeat dampening, stage bonus and privileged multiplier, users scored independently, one episode instead of flapping, threshold respects the budget |
| Ground truth and view models | `tests/test_groundtruth_viewmodel.py` | Answer-key loading (variable rows, supervisor accounts, missing key), dashboard data helpers, and a run of the dashboard script (skipped without Streamlit) |
| Dashboard charts | `tests/test_dashboard_charts.py` | Chart specifications serialise to strict JSON (timestamps, NaN, invalid dates) |

With all project dependencies installed, all **31 tests pass** (verified on Windows with Streamlit installed). If Streamlit is absent, the Streamlit AppTest smoke test is skipped and the other 30 run. The GitHub Actions workflow in `.github/workflows/tests.yml` runs the tests and a short pipeline run on every push.

**Validation scope.** The pipeline and evaluation were run on the included synthetic dataset. The project review notes are in [docs/VALIDATION.md](docs/VALIDATION.md). The real CERT r4.2 dataset has not been run through this project.

> [!NOTE]
> **Dashboard validation:** the Streamlit AppTest smoke test passed on Windows with Streamlit installed. Automated AppTest does not fully verify browser layout, every chart interaction, or visual responsiveness. Manually open the dashboard and exercise filters, investigation views, and charts before a live demonstration. The real CERT r4.2 dataset has not been validated.

---

## 22. Limitations

1. **Synthetic data.** The demo dataset is generated, and its incidents are cleaner than real insider activity.
2. **Circular evaluation.** The generator and the rules were written from the same scenario descriptions, so the demo metrics demonstrate the pipeline and are not an independent benchmark.
3. **Real data not validated.** The real CERT r4.2 dataset has not been run through this project. Run it and record your own numbers before quoting any.
4. **CERT is itself synthetic and dense.** r4.2 has a far higher share of insiders than a real organisation, so precision there is not what a real deployment would see.
5. **Scenario-specific rules.** The rules target the three public CERT scenarios (for example `wikileaks.org`). Real insiders behave differently, so this is a method and a template, not a product.
6. **Modest alert precision.** In the demo, 17 of 27 alerts do not match a planted incident.
7. **Some rules are untested or noisy.** ITD-007 never fired in the demo, and ITD-004, ITD-005, ITD-009, ITD-012 and ITD-013 produced mostly background hits.
8. **Slow-burn behaviour is caught late.** Scenario 2 incidents were detected 15 to 20 days into their windows.
9. **PC ownership uses the whole period.** It is computed over all days, like asset-inventory data, rather than only from earlier days.
10. **Heuristic scores.** Weights, thresholds and ATT&CK mappings are analyst judgement. The default threshold was chosen on the demo data. Risk points are not calibrated probabilities.
11. **Metadata only.** The detector does not inspect file contents or email bodies.
12. **No live integration and no response.** The project reads local files, has no SIEM integration, and performs no automated response.
13. **Dashboard not UI-tested.** See [Testing and validation](#21-testing-and-validation).
14. **Python and dependency compatibility.** The requirements were developed against Python 3.13 and pandas 3.0 or newer. The tests also pass on Python 3.15 (Windows), but compatibility on other Python/pandas combinations is not guaranteed.

---

## 23. Future enhancements

| Area | Planned improvement |
|---|---|
| Real-data validation | Run on the authorised CERT r4.2 dataset, publish reproducible results, and check the 14.5 GB HTTP processing time and memory |
| Evaluation design | Temporal hold-out evaluation, noisier synthetic generators, and tests that are independent of the scenario descriptions |
| Rules | Tighten the noisy rules, test ITD-007 with data that exercises it, and add rules beyond the three CERT scenarios |
| Slow-burn detection | Stronger handling of low-and-slow behaviour such as sustained job searching before data theft |
| False-positive handling | Allow-lists and suppression for approved maintenance, shared systems and sanctioned transfers; analyst feedback capture |
| Data quality | Schema and data-quality validation reports before processing |
| MITRE ATT&CK | Independent validation of the technique mappings |
| Reproducibility | Configuration versioning and experiment manifests |
| CI automation | Extend the GitHub Actions workflow with a Windows job and coverage reporting |
| Governance | Role-based access, audit logging and retention controls for a controlled deployment |
| Integration | SIEM or SOAR adapters, only after pilot validation and governance approval |

---

## 24. Troubleshooting

| Problem | Fix |
|---|---|
| `ModuleNotFoundError` for `itd` or a package | Run from the project root with the virtual environment active, then run `python -m pip install -r requirements-dev.txt`. |
| `logon.csv not found` | Point `--data-dir` at the folder that directly contains `logon.csv`. Other missing sources only disable their dependent rules. |
| Dashboard cannot find results | Run the pipeline first and make sure the sidebar results folder matches the `--out-dir` you used. It needs `alerts.csv`, `daily_risk.csv` and `run_summary.json`. |
| `Timestamp is not JSON serializable` | Stop Streamlit with `Ctrl+C`. Make sure `dashboard/app.py` and `dashboard/charts.py` are from the same version of this repository, then restart. |
| `Unknown config keys` | Remove or correct the key in your `--config` JSON file. Valid keys are listed in section 20. |
| `streamlit` is not recognised | Run `python -m streamlit run dashboard/app.py`. |
| HTTP step is very slow | Use a fast local disk and allow time, or add `--no-http-content` (less coverage). |
| PowerShell blocks activation | Run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`, then activate again. |
| Dependency installation fails | Use Python 3.13 as the documented baseline and install from `requirements-dev.txt`; pandas 3.0 or newer is required. Python 3.15 is also known to work on Windows. |
| Mermaid diagrams show as code | View the README on GitHub, which renders Mermaid. |

---

## 25. Responsible use

- Use only data you are authorised to access and analyse.
- Minimise collected fields and restrict access to outputs. Treat alerts and case reports as sensitive security information.
- Set retention and deletion policies before processing employee activity.
- Do not use sensitive personal attributes or psychometric scores as detection features. This project intentionally does not use `psychometric.csv`.
- Treat every alert as a lead for investigation, not a finding of guilt or intent.
- Validate alerts against the original logs and business context: shared workstations, IT support, approved transfers and deadlines.
- Never use an alert score as the sole basis for an employment, disciplinary or legal decision.
- Follow applicable privacy, labour, employment and data-protection requirements.
- Keep synthetic data clearly labelled, and never commit the real CERT dataset, its answer key, secrets or a virtual environment.

---

## 26. Conclusion

The Scenario-Based Insider Threat Detector demonstrates an end-to-end, explainable workflow for insider-risk analytics: chunked ingestion, user-day features, personal baselines, 13 documented rules, time-aware risk scoring, alert episodes, case reports and a dashboard, backed by automated tests and a ground-truth evaluation kept separate from detection.

On the bundled synthetic dataset, 13,320 user-day records produce 27 alert episodes on 22 of 80 accounts. All 10 planted incidents are detected, ranking quality is high (ROC-AUC 0.922), and the rules edge out a generic Isolation Forest at the same workload. The evaluation also shows the weaker side: alert precision is 37%, several rules are noisy or untested, and slow-burn incidents are caught late.

These results describe the prototype's behaviour on synthetic data. They do not establish accuracy on real insiders or readiness for an operational SOC. The next step is validation on the authorised real CERT r4.2 dataset.

| | |
|---|---|
| **Status** | Educational research prototype, implemented and locally evaluated on synthetic data |
| **Input source** | Synthetic CERT r4.2-format dataset (real r4.2 not yet validated) |
| **Primary outputs** | Alert episodes, case reports, evaluation files, dashboard views |
| **Operational status** | Not connected to a SIEM and not for production use |
