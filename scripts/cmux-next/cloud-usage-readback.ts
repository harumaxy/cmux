/**
 * `cmux vm usage` beside the platform meter (cmux#68203): signs in as the agent test account
 * (CMUX_DOGFOOD_STACK_EMAIL/_PASSWORD), reads `cloud.usage.current` raw, runs CMUX_PATH
 * `vm usage --json` and `vm usage` on the direct route (CMUX_CLOUD_ACCESS_TOKEN, CMUX_CLOUD_API_URL,
 * no app socket), reads the meter again, and says whether vcpu_seconds, memory_gib_seconds and
 * stored_gib_seconds match. The CLI's read falls between the two meter reads, so a match is a value
 * within [before, after]. `usage.summary` is printed too when the account may read it.
 *
 * Read only: no machine is made. Money fields print as "$…" and the token is scrubbed, so the log
 * can be quoted in public text as is. A mismatch exits 1.
 */
import { spawnSync } from "node:child_process";
import { Api, passwordSignIn, resolveBackend, scrub, STACK } from "./cloud-journey.ts";

const env = process.env;
const fail = (why: string): never => {
  console.error(`usage readback: FAIL: ${why}`);
  process.exit(1);
};
const cmux = env.CMUX_PATH || fail("CMUX_PATH (this pull request's cmux-tui) is not set");
const email = env.CMUX_DOGFOOD_STACK_EMAIL;
const password = env.CMUX_DOGFOOD_STACK_PASSWORD;
if (!email || !password) fail("no CMUX_DOGFOOD_STACK_EMAIL/_PASSWORD (the agent test account)");
const backend = resolveBackend(env.TARGET || "staging");
const { access } = await passwordSignIn(STACK[backend.stack], email!, password!);
const secrets = [password!, access];
const api = new Api(backend.api);
api.bearer = access;

const MONEY = /usd|cents|price|spend|cost|amount|balance|credit|payment/i;
/** Money fields print as "$…", billing-account fields are left out; unit numbers stay. */
const redact = (value: unknown): unknown => {
  if (Array.isArray(value)) return value.map(redact);
  if (value && typeof value === "object") {
    return Object.fromEntries(
      Object.entries(value)
        .filter(([k]) => !/_mode$|provider|customer/i.test(k))
        .map(([k, v]) => [k, MONEY.test(k) ? "$…" : redact(v)]),
    );
  }
  return value;
};
const clean = (text: string) => scrub(text, secrets).replace(/\$\s?[\d][\d,]*(\.\d+)?/g, "$…");
const show = (label: string, value: unknown) => console.log(`--- ${label}\n${clean(JSON.stringify(redact(value), null, 2))}`);

const cli = (args: string[]) => {
  const r = spawnSync(cmux, ["vm", "usage", ...args], {
    env: { ...env, CMUX_CLOUD_ACCESS_TOKEN: access, CMUX_CLOUD_API_URL: backend.api, CMUX_DOGFOOD_STACK_PASSWORD: "" },
    encoding: "utf8",
    timeout: 120_000,
  });
  return { status: r.status, out: clean(r.stdout ?? ""), err: clean(r.stderr ?? "") };
};

const before = await api.op("cloud.usage.current", {});
const json = cli(["--json"]);
const human = cli([]);
const after = await api.op("cloud.usage.current", {});
const summary = await api.op("usage.summary", {}).catch((e: Error) => ({ unreadable: clean(e.message) }));

console.log(`usage readback (${backend.name}) at ${new Date().toISOString()}`);
show("cloud.usage.current (before the CLI)", before);
show("cloud.usage.current (after the CLI)", after);
show("usage.summary", summary);
console.log(`--- cmux vm usage --json: exit ${json.status}\n${json.out}${json.err ? `\n(stderr) ${json.err.slice(-1500)}` : ""}`);
console.log(`--- cmux vm usage: exit ${human.status}\n${human.out}${human.err ? `\n(stderr) ${human.err.slice(-1500)}` : ""}`);
if (json.status !== 0) fail(`vm usage --json exited ${json.status}`);

let view: any;
try {
  view = JSON.parse(json.out);
  view = view?.result ?? view;
} catch {
  fail("vm usage --json answered no JSON");
}
const unwrap = (a: any) => a?.result ?? a;
const b = unwrap(before);
const a = unwrap(after);
let ok = true;
for (const field of ["vcpu_seconds", "memory_gib_seconds", "stored_gib_seconds"]) {
  const lo = Math.min(Number(b[field]), Number(a[field]));
  const hi = Math.max(Number(b[field]), Number(a[field]));
  const got = Number(view[field]);
  const match = got >= lo - 1e-6 && got <= hi + 1e-6;
  ok &&= match;
  console.log(`${field}: cli ${got} meter ${lo === hi ? lo : `${lo}..${hi}`} ${match ? "MATCH" : "MISMATCH"}`);
}
if (!ok) fail("a CLI total is outside the meter's before/after reads");
console.log(`usage readback: PASS (${backend.name})`);
