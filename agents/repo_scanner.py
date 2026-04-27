"""
Repo Scanner - Repository crawling for SentinelAgents

Handles scanning of:
- GitHub repositories (via URL)
- Local file systems
- Single Python files
""" 

import os
import re
from pathlib import Path
from typing import List, Dict, Optional, Union


class RepoScanner:
    """Scanner for Python code repositories."""

    def __init__(self, source: str):
        """
        Initialize scanner with source.

        Args:
            source: GitHub URL, local directory path, or file path
        """
        self.source = source
        self.files = []

    def scan(self) -> List[str]:
        """
        Scan source and return list of Python files.

        Returns:
            List of file paths to process
        """
        if self._is_github_url(self.source):
            return self._scan_github()
        elif os.path.isfile(self.source):
            return [self.source]
        elif os.path.isdir(self.source):
            return self._scan_local_directory()
        else:
            raise ValueError(f"Invalid source: {self.source}")

    @staticmethod
    def _is_github_url(source: str) -> bool:
        """Check if source is a GitHub URL."""
        return source.startswith("http") and "github.com" in source

    def _scan_github(self) -> List[str]:
        """
        Scan GitHub repository using the GitHub API.

        Returns:
            List of raw URLs to Python files
        """
        import requests
        import os
        import re

        # Extract owner and repo from URL
        match = re.search(r"github\.com/([^/]+)/([^/?#]+)", self.source)
        if not match:
            print(f"Invalid GitHub URL: {self.source}")
            return []
            
        owner, repo = match.groups()
        if repo.endswith('.git'):
            repo = repo[:-4]
        
        headers = {
            "Accept": "application/vnd.github.v3+json"
        }
        token = os.getenv("GITHUB_TOKEN")
        if token:
            headers["Authorization"] = f"token {token}"
            
        # Try to get the default branch
        api_url = f"https://api.github.com/repos/{owner}/{repo}"
        response = requests.get(api_url, headers=headers)
        if response.status_code != 200:
            print(f"Failed to access GitHub API: {response.text}")
            return []
            
        default_branch = response.json().get("default_branch", "main")
        
        # Get the tree recursively
        tree_url = f"https://api.github.com/repos/{owner}/{repo}/git/trees/{default_branch}?recursive=1"
        tree_response = requests.get(tree_url, headers=headers)
        if tree_response.status_code != 200:
            print(f"Failed to fetch repository tree: {tree_response.text}")
            return []
            
        tree = tree_response.json().get("tree", [])
        
        SUPPORTED_EXTENSIONS = (".py", ".java", ".js", ".ts", ".php")
        source_urls = []
        for item in tree:
            path = item.get("path", "")
            if item.get("type") == "blob" and path.endswith(SUPPORTED_EXTENSIONS):
                # Skip vendor/test/build directories
                skip_dirs = {"node_modules", "vendor", ".git", "build", "dist", "target", "__pycache__"}
                parts = path.split("/")
                if any(p in skip_dirs for p in parts[:-1]):
                    continue
                raw_url = f"https://raw.githubusercontent.com/{owner}/{repo}/{default_branch}/{path}"
                source_urls.append(raw_url)

        return source_urls

    def _scan_local_directory(self) -> List[str]:
        """
        Recursively scan local directory for Python files.

        Excludes:
        - __pycache__ directories
        - .venv directories
        - venv directories
        - .git directories
        - node_modules (if present)

        Returns:
            List of Python file paths
        """
        source_files = []
        exclude_dirs = {"__pycache__", ".venv", "venv", ".git", "node_modules", ".pytest_cache", "target", "build", "dist"}
        SUPPORTED_EXTENSIONS = (".py", ".java", ".js", ".ts", ".php")

        for root, dirs, files in os.walk(self.source):
            # Remove excluded directories in-place to prevent traversal
            dirs[:] = [d for d in dirs if d not in exclude_dirs]

            for file in files:
                if file.endswith(SUPPORTED_EXTENSIONS):
                    filepath = os.path.join(root, file)
                    source_files.append(filepath)

        return source_files

    def get_source_files(self) -> List[str]:
        """
        Get list of all supported source files found.

        Returns:
            List of file paths/URLs
        """
        if not self.files:
            self.files = self.scan()
        return self.files

    # Backwards-compatible alias
    def get_python_files(self) -> List[str]:
        return self.get_source_files()


def load_file_content(filepath: str) -> Optional[str]:
    """
    Load content of a Python file.

    Args:
        filepath: Path to file or raw GitHub URL

    Returns:
        File content or None if file cannot be read
    """
    if filepath.startswith("http"):
        import requests
        import os
        try:
            headers = {}
            token = os.getenv("GITHUB_TOKEN")
            if token:
                headers["Authorization"] = f"token {token}"

            response = requests.get(filepath, headers=headers)
            response.raise_for_status()
            return response.text
        except Exception as e:
            print(f"Error downloading {filepath}: {e}")
            return None
    else:
        try:
            with open(filepath, "r", encoding="utf-8") as f:
                return f.read()
        except Exception as e:
            print(f"Error loading {filepath}: {e}")
            return None


def extract_functions(content: str) -> Dict[str, str]:
    """
    Extract all function definitions from Python code.

    Args:
        content: Python source code

    Returns:
        Dict mapping function names to function bodies
    """
    functions = {}

    # Simple regex-based function extraction
    # Production would use AST for accuracy
    pattern = r"def\s+(\w+)\s*\([^)]*\):\s*(?:.*?)(?=\ndef\s|\nclass\s|\Z)"

    matches = re.finditer(pattern, content, re.DOTALL)
    for match in matches:
        func_name = match.group(1)
        func_body = match.group(0)
        functions[func_name] = func_body

    return functions


def find_python_files(
    source: Union[str, List[str]],
    recursive: bool = True
) -> List[str]:
    """
    Find all Python files in given source(s).

    Args:
        source: Single path/URL or list of paths/URLs
        recursive: Whether to recursively search directories

    Returns:
        List of Python file paths
    """
    if isinstance(source, str):
        source = [source]

    all_files = []

    for src in source:
        scanner = RepoScanner(src)
        files = scanner.scan()
        all_files.extend(files)

    return all_files


def batch_files(files: List[str], batch_size: int = 10) -> List[List[str]]:
    """
    Batch files for parallel processing.

    Args:
        files: List of file paths
        batch_size: Number of files per batch

    Returns:
        List of batches
    """
    batches = []
    for i in range(0, len(files), batch_size):
        batches.append(files[i : i + batch_size])
    return batches
