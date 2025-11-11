from azure.identity import DefaultAzureCredential
from azure.keyvault.secrets import SecretClient
from azure.core.exceptions import ResourceNotFoundError, ClientAuthenticationError
import os
import logging
from typing import Optional

logger = logging.getLogger(__name__)

def _get_keyvault_client() -> Optional[SecretClient]:
    """Initialize Key Vault client with error handling."""
    try:
        keyvault_name = os.getenv('AZURE_KEY_VAULT_NAME')
        if not keyvault_name:
            logger.warning("AZURE_KEY_VAULT_NAME environment variable not set")
            return None

        credential = DefaultAzureCredential()
        kv_url = f"https://{keyvault_name}.vault.azure.net"
        client = SecretClient(vault_url=kv_url, credential=credential)

        logger.info(f"Key Vault client initialized for: {kv_url}")
        return client

    except Exception as e:
        logger.error(f"Failed to initialize Key Vault client: {str(e)}")
        return None

def get_secret(name: str) -> Optional[str]:
    """
    Retrieve a secret from Azure Key Vault.

    Args:
        name: The name of the secret to retrieve

    Returns:
        The secret value, or None if not found or error occurs

    Raises:
        ValueError: If secret name is invalid
        RuntimeError: If Key Vault access fails
    """
    try:
        if not name or not isinstance(name, str) or not name.strip():
            raise ValueError("Secret name must be a non-empty string")

        client = _get_keyvault_client()
        if not client:
            raise RuntimeError("Key Vault client not available - check configuration")

        secret = client.get_secret(name.strip())
        logger.info(f"Successfully retrieved secret: {name}")
        return secret.value

    except ResourceNotFoundError:
        logger.warning(f"Secret '{name}' not found in Key Vault")
        return None
    except ClientAuthenticationError as e:
        logger.error(f"Authentication failed for Key Vault: {str(e)}")
        raise RuntimeError(f"Key Vault authentication failed: {str(e)}")
    except Exception as e:
        logger.error(f"Error retrieving secret '{name}': {str(e)}")
        raise RuntimeError(f"Failed to retrieve secret '{name}': {str(e)}")
