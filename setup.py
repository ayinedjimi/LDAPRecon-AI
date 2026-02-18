"""Setup configuration for LDAPRecon-AI."""

from setuptools import setup, find_packages

with open("README.md", "r", encoding="utf-8") as fh:
    long_description = fh.read()

with open("requirements.txt", "r", encoding="utf-8") as fh:
    requirements = [line.strip() for line in fh if line.strip() and not line.startswith("#")]

setup(
    name="ldaprecon-ai",
    version="1.0.0",
    author="Ayi NEDJIMI",
    author_email="contact@ayinedjimi-consultants.fr",
    description="Active Directory LDAP Security Auditor with AI-powered analysis",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/ayinedjimi/LDAPRecon-AI",
    project_urls={
        "Website": "https://ayinedjimi-consultants.fr",
        "HuggingFace": "https://huggingface.co/AYI-NEDJIMI",
        "Bug Tracker": "https://github.com/ayinedjimi/LDAPRecon-AI/issues",
    },
    package_dir={"": "src"},
    packages=find_packages(where="src"),
    python_requires=">=3.9",
    install_requires=requirements,
    extras_require={
        "dev": ["pytest>=7.0", "pytest-cov>=4.0", "black", "flake8", "mypy"],
    },
    entry_points={
        "console_scripts": [
            "ldaprecon-ai=ldaprecon_ai.cli:main",
        ],
    },
    classifiers=[
        "Development Status :: 5 - Production/Stable",
        "Intended Audience :: Information Technology",
        "Intended Audience :: System Administrators",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Topic :: Security",
        "Topic :: System :: Systems Administration :: Authentication/Directory :: LDAP",
    ],
    keywords="active-directory ldap security audit kerberos blue-team",
    license="MIT",
)
