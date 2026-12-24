import { log } from "./log.js";
import { MIN_HIDDEN_LENGTH, hideValue } from "./redact.js";

/**
 * Looks up the variables the user chose to hand to the server, and marks their
 * values as secrets. Messages name the variable only, never its value.
 */
export function passedEnvironment(names: string[]): Record<string, string> {
  const env: Record<string, string> = {};
  for (const name of names) {
    // Also catches NAME=value, which would put the secret on the command line.
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) {
      throw new Error("--pass-env takes only the name of a variable; its value is read from the firewall's environment");
    }
    const value = process.env[name];
    if (!value) throw new Error(`--pass-env ${name}: this variable is not set`);
    if (value.length < MIN_HIDDEN_LENGTH) log(`WARNING: ${name} is too short to be hidden in results and logs`);
    hideValue(name, value);
    env[name] = value;
  }
  return env;
}
