# utils/error_handler.py
"""
Error handling utilities for NRVS
"""

import sys
import traceback
from typing import Callable, Any
from .logger import logger

class NRVSError(Exception):
    """Base exception for NRVS"""
    pass

class ScanError(NRVSError):
    """Scan-related errors"""
    pass

class ConfigurationError(NRVSError):
    """Configuration-related errors"""
    pass

class NetworkError(NRVSError):
    """Network-related errors"""
    pass

def handle_errors(func: Callable) -> Callable:
    """Decorator to handle errors gracefully"""
    def wrapper(*args, **kwargs) -> Any:
        try:
            return func(*args, **kwargs)
        except KeyboardInterrupt:
            logger.info("Scan interrupted by user")
            raise
        except NetworkError as e:
            logger.error(f"Network error: {e}")
            return None
        except ConfigurationError as e:
            logger.error(f"Configuration error: {e}")
            return None
        except ScanError as e:
            logger.error(f"Scan error: {e}")
            return None
        except Exception as e:
            logger.error(f"Unexpected error in {func.__name__}: {e}")
            logger.debug(traceback.format_exc())
            return None
    return wrapper

def validate_scan_parameters(target: str, ports: str, threads: int) -> bool:
    """Validate scan parameters before starting"""
    if not target:
        raise ConfigurationError("Target is required")
    
    if threads < 1 or threads > 1000:
        raise ConfigurationError(f"Invalid thread count: {threads}. Must be between 1-1000")
    
    # Basic target validation
    if target not in ['local', 'localhost'] and not any(c in target for c in ['.', ':']):
        raise ConfigurationError(f"Invalid target format: {target}")
    
    return True