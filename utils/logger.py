# utils/logger.py
"""
Advanced logging system for NRVS
"""

import logging
import sys
import os
from datetime import datetime

class NRVSLogger:
    def __init__(self, name='NRVS', log_level='INFO', log_file=None):
        self.logger = logging.getLogger(name)
        self.logger.setLevel(getattr(logging, log_level.upper()))
        
        # Create formatter
        formatter = logging.Formatter(
            '%(asctime)s - %(name)s - %(levelname)s - %(message)s',
            datefmt='%Y-%m-%d %H:%M:%S'
        )
        
        # Console handler
        console_handler = logging.StreamHandler(sys.stdout)
        console_handler.setFormatter(formatter)
        self.logger.addHandler(console_handler)
        
        # File handler
        if log_file:
            # Create log directory if it doesn't exist
            log_dir = os.path.dirname(log_file)
            if log_dir and not os.path.exists(log_dir):
                os.makedirs(log_dir)
                
            file_handler = logging.FileHandler(log_file)
            file_handler.setFormatter(formatter)
            self.logger.addHandler(file_handler)
    
    def debug(self, message):
        self.logger.debug(message)
    
    def info(self, message):
        self.logger.info(message)
    
    def warning(self, message):
        self.logger.warning(message)
    
    def error(self, message):
        self.logger.error(message)
    
    def critical(self, message):
        self.logger.critical(message)
    
    def scan_start(self, target, scan_type):
        self.info(f"Scan started: {scan_type} scan on {target}")
    
    def scan_complete(self, target, duration, hosts_found=0):
        self.info(f"Scan completed: {hosts_found} hosts found on {target} in {duration:.2f}s")
    
    def scan_error(self, target, error):
        self.error(f"Scan failed on {target}: {error}")

# Global logger instance
logger = NRVSLogger()

def setup_logging(log_level='INFO', log_file=None):
    """Setup logging configuration"""
    global logger
    logger = NRVSLogger(log_level=log_level, log_file=log_file)