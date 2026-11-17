# 12-minute classroom demonstration

## Before class (5 minutes)

1. Double-click `start-demo.bat`. It resets the synthetic data and opens the browser signed in as administrator.
2. Keep the console window open. Copy the **Auditor** link from it into a note for step 9.
3. Use a browser zoom of 100-125% and a window at least 1280 px wide.
4. Optional: if Ollama is installed and `llama3.2:3b` is pulled, the navigation footer shows **Local AI ready**.
   Otherwise it shows **Rule-based answers** or **Local AI not running**. Both are fine.
5. Backup plan: `docs/screenshots/` has every screen. The case report PDF can be downloaded ahead of time from Reports.

## Running order

| Time | Screen | Show | Say |
|---|---|---|---|
| 0:00 | Overview | the investigation at the top, the four-step sequence, score 20 and grade F | "Small clinics cannot afford enterprise identity tools. AD-Sentinel turns a read-only scan into a to-do list. This is a synthetic clinic." |
| 1:30 | Findings | click the matrix cell with 3 findings, then open PRV-01 | "Severity drives the score; likelihood and impact drive the order. Each finding names the HIPAA and PCI control and the manual fix. Nothing is changed automatically." |
| 3:00 | Identities | filter **Left the clinic**, open Tessa Whitfield | "HR says she left on Nov 1. The account is still enabled. The timeline marks what is confirmed and what someone only reported." |
| 4:30 | Investigation | Open investigation from the profile banner; Summary tab | "Two conflicts, six verifications outstanding. Everything here comes from the evidence." Open the Evidence tab and filter to Conflicting. |
| 5:30 | Investigation | Checklist tab: Update C2, choose Verified with no note, then add a note | "Verified needs a basis. You cannot just tick the box." The header goes from 2 to 3 of 8. |
| 7:00 | AI Analyst | Ask the analyst; click the E4 citation; click "What should happen next?" | "Every statement points to its evidence, shown beside the conversation. This label says whether an AI model wrote the answer or the built-in rules did." |
| 8:30 | Work queue | open a task, change status, add a note; New task | "Follow-up work has an owner and a due date. Overdue items are grouped first." |
| 9:30 | Auditor | open the Auditor link in a private window | "An auditor sees everything but cannot change anything. The server enforces it, not just the screen." |
| 10:15 | Reports, Settings | preview and download the investigation PDF; Settings > Activity log | "A case report for the file, CSV exports, and a log of every action, including my changes a minute ago." |
| 11:00 | Settings | Protections | "Read-only scan, coverage and backup gates, evidence-grounded AI, local only. Next: run it against the lab domain controller." |

## If something goes wrong

- **Browser shows the sign-in page:** the session expired or the window was closed. Use the administrator
  link in the console, or run `start-demo.bat` again.
- **"Port in use":** another copy is running. Close the other console window or use the port it printed.
- **An answer says the local model was not used:** that is expected without Ollama. The rule-based answer is shown instead.
