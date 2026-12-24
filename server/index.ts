import { tidy } from "./accounts.ts";
import { createApp } from "./app.ts";
import { db } from "./db.ts";
import { stopUnfinished } from "./scans.ts";

stopUnfinished();
tidy();
setInterval(tidy, 60 * 60 * 1000).unref();

const port = Number(process.env.PORT) || 4000;
const server = createApp().listen(port, () => console.log(`Security Hub is on http://localhost:${port}`));

for (const signal of ["SIGINT", "SIGTERM"]) {
  process.once(signal, () => {
    server.close(() => {
      db.close();
      process.exit(0);
    });
    server.closeIdleConnections();
    setTimeout(() => process.exit(0), 5000).unref();
  });
}
