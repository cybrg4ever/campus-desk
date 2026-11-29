# Campus Desk

A local student help-desk portal for the 2026/27 **Web security** project proposed by Alix Bergeret. Students open tickets and follow their conversations. Support staff see the queue, reply and close requests.

## Run on Windows

1. Extract the ZIP. Open the folder containing app.py in VS Code.
2. Select Terminal → New Terminal and run `py app.py` with Python 3.10 or newer installed. On Linux or macOS use `python3 app.py`.
3. On first launch the terminal displays three randomly generated passwords for the fictional accounts alice, bob and support. Save them privately for your demo. Each database has its own credentials.
4. Open http://127.0.0.1:8765 and sign in as alice. Keep the terminal open during the demo. Ctrl+C stops the server.

SQLite creates campus.sqlite3 alongside the app. Later launches reuse the saved accounts and tickets. To start a separate demonstration, run `py app.py --database another-demo.sqlite3` with a new filename. If another project uses port 8765, add `--port 8766` and open the address printed at startup.

## Three-minute demonstration

1. As alice, create a ticket with subject **O'Brien's timetable** and a fictional description. Copy its address from the location bar. Capture the ticket detail screen as **Figure 1 — Owner view**.
2. Sign out. Sign in as bob and open the copied address. The portal displays **Ticket unavailable**. Capture this as **Figure 2 — Ownership check**.
3. Sign out and sign in as support. Open the same ticket, reply, and choose **Close ticket**. Capture the closed status and staff response as **Figure 3 — Staff resolution**.
4. Sign back in as alice to see the resolution. Run `py evaluate.py` in a second terminal and capture the summary as **Figure 4 — Evaluation**. Tests run against a separate temporary database.

## Files

- app.py implements the page routes, database schema, sessions and access rules.
- static/style.css provides the responsive layout.
- evaluate.py checks actual HTTP requests with separate sessions for each account.
- evaluation.txt contains the captured results.
- PROJECT.md contains the research question, design, evaluation and scope.

Only use fictional information for this local prototype. It starts on the computer's loopback interface. Deployment for real students would require institutional review, HTTPS, operational monitoring, credential recovery, login throttling and a reviewed production hosting configuration.
