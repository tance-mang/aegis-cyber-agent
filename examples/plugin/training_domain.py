from aegis_cyber_agent.domains import DomainPlugin

def create_plugin():
    return DomainPlugin(
        name="training", version="0.1", supported_tasks=("encoding",),
        capabilities=("base64-decode",), required_tools=("decode", "extract"),
        safety_policy="Only finite text transformations; task tool allowlist applies",
        strategy="Decode the supplied text and submit the flag for independent validation.",
    )
