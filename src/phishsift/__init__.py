"""PhishSift — explainable offline phishing/scam URL risk checker.

Pure lexical analysis: the URL is inspected as text and is never
fetched, resolved or followed.
"""

from .service import analyze_batch, analyze_url

__version__ = "0.1.0"
__all__ = ["analyze_url", "analyze_batch", "__version__"]
