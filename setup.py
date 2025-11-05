from setuptools import setup, find_packages

setup(
    name="log_analyzer",
    version="0.1.0",
    packages=find_packages(exclude=["tests"]),
    # Include top-level single-file modules so entry points can import them
    py_modules=["analyzer", "report", "rules"],
    install_requires=[],
    entry_points={
        "console_scripts": [
            "log-analyzer=analyzer:main",
        ],
    },
    python_requires=">=3.7",
)