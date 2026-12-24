import type { Verdict } from "../../server/scan/types.ts";
import type { Check, Lane, Severity } from "../../server/scan/types.ts";
import { count } from "./api.ts";
import type { Kind } from "./bag.ts";

export const LANES: Lane[] = ["secret", "package", "code", "pipeline"];
export const LANE_WORDS: Record<Lane, { name: string; found: [string, string]; reads: string }> = {
  secret: { name: "Keys and passwords", found: ["key", "keys"], reads: "Looking for keys and passwords" },
  package: { name: "Packages", found: ["package", "packages"], reads: "Asking OSV.dev about each package" },
  code: { name: "Unsafe code", found: ["unsafe line", "unsafe lines"], reads: "Reading the code" },
  pipeline: { name: "Pipeline", found: ["pipeline problem", "pipeline problems"], reads: "Reading the pipeline and containers" },
};
export const SEVERITY_WORDS: Record<Severity, string> = { critical: "Critical", high: "High", medium: "Medium", low: "Low" };
export const KIND_WORDS: Record<Kind, [string, string]> = {
  code: ["Code", "a book"],
  style: ["Pages and styles", "a bottle"],
  lock: ["Package lists", "a coil of cable"],
  settings: ["Settings", "a phone"],
  picture: ["Pictures and fonts", "a camera"],
  words: ["Documents", "a pen"],
  test: ["Tests", "an umbrella"],
  other: ["Everything else", "something folded"],
};

export function sayVerdict(verdict: Verdict, open: Record<Severity, number>) {
  const serious = open.critical + open.high;
  const rest = open.medium + open.low;
  if (verdict === "stop") return { sign: "Stop", text: `${count(serious, "serious thing")} to fix before this ships${rest ? `, and ${rest} smaller` : ""}.` };
  if (verdict === "look") return { sign: "Have a look", text: `Nothing serious, but ${count(rest, "thing")} could be better.` };
  if (verdict === "clear") return { sign: "Clear", text: "Nothing was found in what was read." };
  return { sign: "Not checked", text: "Nothing was found, but not everything could be checked, so this isn't a pass." };
}

export function sayCheck(lane: Lane, { state, read }: Check, found: number) {
  const what = lane === "package" ? count(read, "package") : count(read, "file");
  if (state === "failed") return "Couldn't be checked";
  if (state === "none") return "None in this repo";
  if (!read) return "Couldn't be read";
  const part = state === "part" ? ", partly read" : "";
  if (lane === "package" && found) return `${found.toLocaleString("en")} of ${what}${part}`;
  return `${found ? count(found, ...LANE_WORDS[lane].found) : "Nothing"} in ${what}${part}`;
}
