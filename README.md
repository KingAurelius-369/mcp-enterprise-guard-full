# mcp-enterprise-guard

FastAPI MCP skeleton for integrating Azure AD OBO tokens, AD group-based auth, and signed audit events to Azure Log Analytics.

See `src/` for the application code, `k8s/` for manifests, `helm/` for a Helm chart, and `scripts/` for provisioning helpers.

Quickstart:
- Build and push image to ACR.
- Deploy to AKS (workload identity recommended).
