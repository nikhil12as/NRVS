# utils/progress.py
"""
Progress tracking utilities for NRVS
"""

import time
import sys
from typing import Callable

class ProgressBar:
    def __init__(self, total: int, description: str = "Progress", width: int = 50):
        self.total = total
        self.description = description
        self.width = width
        self.start_time = time.time()
        self.completed = 0
        
    def update(self, n: int = 1):
        """Update progress"""
        self.completed += n
        elapsed = time.time() - self.start_time
        percent = self.completed / self.total
        bar_width = int(self.width * percent)
        bar = '█' * bar_width + '-' * (self.width - bar_width)
        
        if self.completed > 0:
            eta = elapsed * (self.total - self.completed) / self.completed
        else:
            eta = 0
            
        sys.stdout.write(f'\r{self.description}: |{bar}| {self.completed}/{self.total} '
                        f'({percent:.1%}) ETA: {eta:.1f}s')
        sys.stdout.flush()
        
    def finish(self):
        """Finish progress bar"""
        elapsed = time.time() - self.start_time
        sys.stdout.write(f'\r{self.description}: Completed {self.total}/{self.total} '
                        f'in {elapsed:.2f}s{" " * (self.width + 20)}\n')
        sys.stdout.flush()

def track_progress(iterable, total: int = None, description: str = "Processing"):
    """Track progress of an iterable"""
    if total is None:
        total = len(iterable) if hasattr(iterable, '__len__') else None
        
    if total is None:
        # Can't show progress bar without knowing total
        for item in iterable:
            yield item
    else:
        progress = ProgressBar(total, description)
        for i, item in enumerate(iterable):
            yield item
            progress.update(1)
        progress.finish()