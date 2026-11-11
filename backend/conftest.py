# conftest.py — project-level pytest configuration
#
# This file lives next to test_main.py inside /backend.
# It disables third-party pytest plugins (deepeval, langsmith) that are installed
# globally on this machine but are unrelated to ScamHire AI.  Those plugins make
# outbound network calls during test startup which block indefinitely in a
# sandbox environment that restricts external network access.
#
# When running pytest on your own machine WITHOUT sandbox restrictions you may
# remove this file — the tests will still pass, just with extra plugin output.

collect_ignore_glob = []

import os

# Suppress LangSmith / LangChain telemetry so it does not make outbound
# network calls during testing (which hangs in network-restricted environments).
os.environ.setdefault("LANGCHAIN_TRACING_V2", "false")
os.environ.setdefault("LANGCHAIN_TRACING", "false")
os.environ.setdefault("LANGSMITH_TRACING", "false")


def pytest_configure(config):
    """
    Deregister globally installed plugins that are not needed for this project
    and that make blocking network calls during test session startup.
    """
    for plugin_name in ("deepeval", "langsmith"):
        try:
            # `config.pluginmanager.get_plugin` returns None if not registered.
            plugin = config.pluginmanager.get_plugin(plugin_name)
            if plugin is not None:
                config.pluginmanager.unregister(plugin, name=plugin_name)
        except Exception:
            pass  # If unregistration fails for any reason, just continue.
