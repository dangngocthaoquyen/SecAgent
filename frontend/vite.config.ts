import { defineConfig } from "vitest/config";

// Only same-origin loopback requests may cross the development proxy.
function localPort(name:string,fallback:number){
  const value=process.env[name];
  if(value===undefined)return fallback;
  if(!/^[0-9]{1,5}$/.test(value)||Number(value)<1||Number(value)>65535)throw Error(`Invalid ${name}.`);
  return Number(value);
}
const frontendPort=localPort('SECAGENT_FRONTEND_PORT',5173);
const workflowPort=localPort('SECAGENT_WORKFLOW_PROXY_PORT',8092);
const reportingPort=localPort('SECAGENT_REPORTING_PROXY_PORT',8091);
const localToken=process.env.SECAGENT_LOCAL_PROXY_TOKEN;
if(localToken!==undefined&&localToken.length<32)throw Error('Invalid local proxy credential.');
const workflowOrigin=`http://127.0.0.1:${workflowPort}`;
const reportingOrigin=`http://127.0.0.1:${reportingPort}`;
const privileged=new Set(['/api/testing/provider-credentials','/api/testing/managed-targets','/api/testing/managed-targets/validate',
 '/api/testing/managed-targets/create','/api/testing/managed-targets/update',
 '/api/testing/managed-targets/review','/api/testing/connection-checks','/api/testing/discoveries','/api/testing/discovery-probes',
 '/api/testing/datasets','/api/testing/datasets/validate','/api/testing/datasets/import']);
privileged.add('/api/testing/application-contexts/save');
privileged.add('/api/testing/managed-targets/delete');
privileged.add('/api/testing/managed-targets/session-credentials');
privileged.add('/api/testing/managed-targets/session-credentials/clear');
privileged.add('/api/testing/response-policies/drafts');
privileged.add('/api/testing/generic-runs/preview');
privileged.add('/api/testing/generic-runs/start');
privileged.add('/api/testing/generator/status');
privileged.add('/api/testing/generator/readiness');
privileged.add('/api/testing/generator/generate');
privileged.add('/api/testing/generator/generate-and-run');
privileged.add('/api/testing/generator/generate-and-run/workflows');
const generatorPreviewRead=/^\/api\/testing\/generator\/previews\/prev-[a-f0-9]{32}(?:\/save-status)?$/;
const generatorPreviewWrite=/^\/api\/testing\/generator\/previews\/prev-[a-f0-9]{32}\/(?:edit|save)$/;
const generatorWorkflowRead=/^\/api\/testing\/generator\/generate-and-run\/(?:gnr-[a-f0-9]{32}|submission\/[a-f0-9]{32})$/;
const generatorWorkflowWrite=/^\/api\/testing\/generator\/generate-and-run\/gnr-[a-f0-9]{32}\/(?:rerun|cancel)$/;
const responsePolicyList=/^\/api\/testing\/response-policies\/target\/[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/;
const responsePolicyReview=/^\/api\/testing\/response-policies\/[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\/review$/;
const genericRunRead=/^\/api\/testing\/generic-runs(?:\/(?:[a-f0-9]{32}(?:\/(?:report|unified-report)\.json)?|submission\/[a-f0-9]{32}))?$/;
const genericRunCancel=/^\/api\/testing\/generic-runs\/[a-f0-9]{32}\/cancel$/;
const genericRunResume=/^\/api\/testing\/generic-runs\/[a-f0-9]{32}\/resume\/(?:preview|start)$/;
const discoveryRead=/^\/api\/testing\/discoveries\/[a-f0-9]{32}$/;
const datasetRead=/^\/api\/testing\/datasets\/[a-f0-9]{32}$/;
const evidenceRead=/^\/api\/testing\/(?:evidence-sources\/target\/[A-Za-z0-9][A-Za-z0-9_.-]{0,127}|evidence-captures\/[a-f0-9]{32})$/;
const applicationContextRead=/^\/api\/testing\/application-contexts\/target\/[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/;
const evidenceWrite=/^\/api\/testing\/evidence-sources\/(?:save|collect)$/;
export default defineConfig({
  plugins: [
    {
      name: "local-reporting-boundary",
      configureServer(server) {
        server.middlewares.use((req, res, next) => {
          const host = req.headers.host;
          if (
            ![`127.0.0.1:${frontendPort}`, `localhost:${frontendPort}`].includes(host ?? "") ||
            (req.headers.origin && req.headers.origin !== `http://${host}`) ||
            req.headers["sec-fetch-site"] === "cross-site" ||
            (localToken!==undefined && req.headers['x-secagent-operator']!==undefined)
          ) {
            res.statusCode = 403;
            res.end("Local same-origin access required.");
            return;
          }
          if (req.url?.startsWith("/api/")) {
            const workflow = req.url.startsWith('/api/testing/');
            const workflowAllowed = (req.method === 'GET' && (['/api/testing/health','/api/testing/targets','/api/testing/managed-targets','/api/testing/datasets','/api/testing/generator/status','/api/testing/generator/generate-and-run/workflows'].includes(req.url)||discoveryRead.test(req.url)||datasetRead.test(req.url)||evidenceRead.test(req.url)||applicationContextRead.test(req.url)||responsePolicyList.test(req.url)||genericRunRead.test(req.url)||generatorPreviewRead.test(req.url)||generatorWorkflowRead.test(req.url))) || (req.method === 'POST' && (['/api/testing/target-drafts/validate','/api/testing/connection-checks','/api/testing/discovery-probes','/api/testing/managed-targets/validate','/api/testing/managed-targets/create','/api/testing/managed-targets/update','/api/testing/managed-targets/review','/api/testing/managed-targets/delete','/api/testing/managed-targets/session-credentials','/api/testing/managed-targets/session-credentials/clear','/api/testing/discoveries','/api/testing/datasets/validate','/api/testing/datasets/import','/api/testing/application-contexts/save','/api/testing/response-policies/drafts','/api/testing/generic-runs/preview','/api/testing/generic-runs/start','/api/testing/generator/readiness','/api/testing/generator/generate','/api/testing/generator/generate-and-run'].includes(req.url)||evidenceWrite.test(req.url)||responsePolicyReview.test(req.url)||genericRunCancel.test(req.url)||genericRunResume.test(req.url)||generatorPreviewWrite.test(req.url)||generatorWorkflowWrite.test(req.url)) && req.headers.origin === `http://${host}`);
            const providerCredentialAllowed = req.url === '/api/testing/provider-credentials'
              && (req.method === 'GET' || (['PUT', 'POST', 'DELETE'].includes(req.method ?? '')
                && req.headers.origin === `http://${host}`));
            if (workflow ? !(workflowAllowed || providerCredentialAllowed) : (req.method !== "GET" || !req.url.startsWith("/api/reports/"))) {
              res.statusCode = 405;
              res.end("Read-only reporting route required.");
              return;
            }
            // Origin was validated above; describe this local proxy hop to Flask.
            if (req.headers.origin)
              req.headers.origin = workflow ? workflowOrigin : reportingOrigin;
          }
          next();
        });
      },
    },
  ],
  server: {
    host: "127.0.0.1",
    port: frontendPort,
    strictPort: true,
    cors: false,
    proxy: {
      "/api/reports/": { target: reportingOrigin, changeOrigin: true,
        configure(proxy){proxy.on('proxyReq',(upstream)=>{
          if(localToken!==undefined)upstream.setHeader('X-SecAgent-Operator',localToken);
        });}},
      "/api/testing/": { target: workflowOrigin, changeOrigin: true, timeout: 630000, proxyTimeout: 630000,
        configure(proxy){proxy.on('proxyReq',(upstream,req)=>{
          if(localToken!==undefined&&(privileged.has(req.url??'')||discoveryRead.test(req.url??'')||datasetRead.test(req.url??'')||applicationContextRead.test(req.url??'')||evidenceRead.test(req.url??'')||evidenceWrite.test(req.url??'')||responsePolicyList.test(req.url??'')||responsePolicyReview.test(req.url??'')||genericRunRead.test(req.url??'')||genericRunCancel.test(req.url??'')||genericRunResume.test(req.url??'')||generatorPreviewRead.test(req.url??'')||generatorPreviewWrite.test(req.url??'')||generatorWorkflowRead.test(req.url??'')||generatorWorkflowWrite.test(req.url??'')))upstream.setHeader('X-SecAgent-Operator',localToken);
        });}},
    },
  },
  test: {
    environment: "jsdom",
    setupFiles: ["./src/test/setup.ts"],
    include: ["src/**/*.test.ts*"],
  },
});
