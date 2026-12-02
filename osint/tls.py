"""Use the operating system trust store for verified HTTPS requests."""

import truststore


truststore.inject_into_ssl()
