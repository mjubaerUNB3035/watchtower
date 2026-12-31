\# WatchTower rules for Claude



WatchTower is a live security platform for real customers, built free only.

Real data, real code, real use. No mock features, no fake data.



\## Architecture

\- Distributed system: every capability lives in its own service under services/,

&#x20; with its own app, port, hosted service, and tables.

\- Never fold a capability into the gateway. The gateway only serves dashboard reads

&#x20; and routes work to the owning service.

\- Name the owning service before placing any table, function, or route. If the honest

&#x20; answer is the gateway for anything except dashboard reads, make a new service.

\- Services connect through APIs, shared secrets, and tokens. No new imports between

&#x20; services. Existing cross-service imports are debt to remove, not a pattern to copy.

\- Ports: ingest 8000, api gateway 8001, auth 8002, devices 8003, phishing 8004,

&#x20; checker 8005. Dashboard runs on 5173 locally.

\- Dashboard is in dashboard/, React with Vite and Tailwind, Simple view and Analyst view.



\## How we work

\- One small task at a time. Plan first in Plan mode, I approve, then edit in Manual mode.

\- Edit only what I approved. Mention what is being applied before applying it.

\- Prove every fix with real tests. Say what was tested and what was not.

&#x20; Never call probable proven. Prove the cause before applying a fix.

\- Plain human code, very short label comments. Whole file when I ask for a file.

\- Client steps must be easy for non-IT clients: numbered steps, copy one command,

&#x20; paste the key at the prompt. No assumed WatchTower folder.

\- Dashboard changes: I see the view locally before commit. Give me the exact npm

&#x20; command and the local address, never assume I run it.



\## Git and files

\- Leave parked uncommitted files untouched: WatchTower.pyproj, WatchTower.slnx,

&#x20; requirements.txt, and untracked local files such as logs, build/, dist/.

\- Stage only named files. Never stage everything.

\- Commit, push, and merge only when I ask. I merge pull requests on GitHub.

\- Work on a task branch, never commit new work directly to main.



\## Secrets

\- Secret values are never printed in chat, code, or screenshots.

\- Device keys go only at the waiting prompt, never in a command or message.

\- The gateway reads HOSTED\_DATABASE\_URL only, never plain DATABASE\_URL.

