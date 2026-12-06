// The sandbox runtime's command line, with its settings as Claude Code hands them to the runtime: there an
// `allowedDomains` entry `*` stands for every host, which the runtime's own settings file refuses. Everything else is
// checked as before. SANDBOX_CHECK_RUNTIME is the folder of @anthropic-ai/sandbox-runtime.
const runtime = process.env.SANDBOX_CHECK_RUNTIME;
const { SandboxRuntimeConfigSchema: schema } = await import(`${runtime}/dist/sandbox/sandbox-config.js`);
const check = schema.safeParse.bind(schema);
schema.safeParse = (input) => {
  const hosts = input?.network?.allowedDomains;
  if (!Array.isArray(hosts) || !hosts.includes("*")) {
    return check(input);
  }
  const network = { ...input.network, allowedDomains: hosts.filter((host) => host !== "*") };
  const result = check({ ...input, network });
  if (result.success) {
    result.data.network.allowedDomains.unshift("*");
  }
  return result;
};
await import(`${runtime}/dist/cli.js`);
