import os
from typing import Optional

class Config:
    TENANT_ID = os.getenv("AZURE_TENANT_ID")
    CLIENT_ID = os.getenv("AZURE_CLIENT_ID")
    CLIENT_SECRET = os.getenv("AZURE_CLIENT_SECRET")
    KEYVAULT_NAME = os.getenv("AZURE_KEY_VAULT_NAME")
    ALLOWED_GROUP_ID = os.getenv("ALLOWED_GROUP_ID")
    LOG_ANALYTICS_WORKSPACE_ID = os.getenv("LOG_ANALYTICS_WORKSPACE_ID")

    @classmethod
    def validate_required_config(cls) -> None:
        required_vars = [
            ("AZURE_TENANT_ID", cls.TENANT_ID),
            ("AZURE_CLIENT_ID", cls.CLIENT_ID),
            ("AZURE_CLIENT_SECRET", cls.CLIENT_SECRET),
            ("ALLOWED_GROUP_ID", cls.ALLOWED_GROUP_ID)
        ]

        missing_vars = []
        for var_name, var_value in required_vars:
            if not var_value:
                missing_vars.append(var_name)

        if missing_vars:
            raise ValueError(f"Missing required environment variables: {', '.join(missing_vars)}")

    @classmethod
    def validate_optional_config(cls) -> list[str]:
        optional_vars = [
            ("AZURE_KEY_VAULT_NAME", cls.KEYVAULT_NAME),
            ("LOG_ANALYTICS_WORKSPACE_ID", cls.LOG_ANALYTICS_WORKSPACE_ID)
        ]

        missing_optional = []
        for var_name, var_value in optional_vars:
            if not var_value:
                missing_optional.append(var_name)

        return missing_optional
