import { bindings, defineConfig, exports } from "cf/config";
import * as entrypoint from "./src/index.ts" with { type: "cf-worker" };

export default defineConfig({
  worker: {
    name: "openjarvis-splunk-sentinel",
    compatibilityDate: "2026-11-27",
    compatibilityFlags: ["nodejs_compat"],
    entrypoint,
    domains: ["splunk.weaid.ai"],
    observability: {
      enabled: true,
      logs: {
        enabled: true,
        headSamplingRate: 1,
      },
      traces: {
        enabled: true,
        headSamplingRate: 0.1,
      },
    },
    exports: {
      SentinelStateDO: exports.durableObject({ storage: "sqlite" }),
    },
    env: {
      SENTINEL_STATE: bindings.durableObject({
        worker: "openjarvis-splunk-sentinel",
        exportName: "SentinelStateDO",
      }),
      GEMINI_API_KEY: bindings.secret(),
    },
  },
});
