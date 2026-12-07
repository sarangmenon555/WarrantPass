const gateway = process.env.GATEWAY_URL ?? "http://localhost:8787";
const adminKey = process.env.ADMIN_KEY;

if (!adminKey) {
  console.error("Set ADMIN_KEY first");
  process.exit(1);
}

const res = await fetch(`${gateway}/api/mandates`, {
  method: "POST",
  headers: { "content-type": "application/json", "x-admin-key": adminKey },
  body: JSON.stringify({
    agent: "invoice-bot",
    max: 1500,
    per_tx: 1000,
    approve_over: 800,
    merchants: ["acme-supplies", "cloudhost"],
    scopes: ["inbox:read", "pay"],
    recipients: ["acme-supplies.example"],
    minutes: 120
  })
});

const data = await res.json();
if (!res.ok) {
  console.error(data);
  process.exit(1);
}
console.log(data.token);
