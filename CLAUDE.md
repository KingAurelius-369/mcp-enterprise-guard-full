# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

FastAPI MCP (Model Context Protocol) server skeleton integrating Azure AD On-Behalf-Of (OBO) tokens, AD group-based authorization, and signed audit events to Azure Log Analytics. This is a defensive security application designed for Microsoft 365 integration.

## Core Architecture

- **FastAPI Application**: Entry point in `src/main.py` with health endpoint
- **Authentication Middleware**: `src/middleware/auth_and_audit.py` handles JWT token validation and Azure AD group membership verification
- **Configuration**: `src/app_config.py` manages environment variables for Azure integration
- **MCP Tools**: Located in `src/tools/` - placeholder implementations for Microsoft 365 integrations (Teams, SharePoint, OneDrive)
- **Azure Utilities**:
  - `src/utils/get_obo_token.py` - MSAL On-Behalf-Of token acquisition
  - `src/utils/keyvault.py` - Azure Key Vault integration

## Development Commands

### Local Development
```bash
# Install dependencies
pip install -r requirements.txt

# Set PYTHONPATH and run locally
export PYTHONPATH=/app/src
uvicorn main:app --host 0.0.0.0 --port 8080 --reload
```

### Docker Development
```bash
# Build Docker image
docker build -t mcp-enterprise-guard .

# Run container locally
docker run -p 8080:8080 mcp-enterprise-guard
```

## Deployment

### Azure Container Registry & AKS
- Azure Pipelines: `azure-pipelines.yml` with build, security scanning (Trivy), and Helm deployment
- GitHub Actions: `.github/workflows/ci-cd.yaml` alternative CI/CD pipeline
- Helm Chart: `helm/mcp-enterprise-guard/` for Kubernetes deployment

### Required Environment Variables
- `AZURE_TENANT_ID`: Azure AD tenant identifier
- `AZURE_CLIENT_ID`: Application registration client ID
- `AZURE_CLIENT_SECRET`: Application registration secret
- `AZURE_KEY_VAULT_NAME`: Key Vault name for secrets
- `ALLOWED_GROUP_ID`: Azure AD group ID for authorization
- `LOG_ANALYTICS_WORKSPACE_ID`: Workspace for audit logs

## Security Architecture

The application implements enterprise security controls:

1. **JWT Token Validation**: Middleware extracts and validates Bearer tokens without signature verification (assumes token pre-validation)
2. **Group-Based Authorization**: Verifies user membership in specified Azure AD group
3. **Audit Logging**: HMAC-SHA256 signed events for compliance tracking
4. **On-Behalf-Of Flow**: Uses MSAL to acquire downstream API tokens preserving user context

## MCP Tool Structure

Tools in `src/tools/` follow the pattern:
- SharePoint document access
- Teams messaging capabilities
- OneDrive file operations
- User file uploads

Currently contain placeholder implementations requiring Microsoft Graph API integration.

## Kubernetes Configuration

- Service Account: Uses workload identity (`mcp-msi-sa`) for Azure authentication
- Deployment: 2 replicas by default
- Service: Exposes port 8080
- ConfigMaps/Secrets: Environment variables injected via Helm values

## Notes

- Python 3.12 runtime
- FastAPI with uvicorn ASGI server
- Designed for AKS deployment with Azure workload identity
- Security scanning integrated in CI/CD pipelines