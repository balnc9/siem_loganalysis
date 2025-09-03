# SIEM Log Analysis Tool

A lightweight Security Information and Event Management (SIEM) tool for analyzing security logs from Windows and Linux systems. This tool ingests, normalizes, and analyzes log data to detect suspicious activities and generate security alerts.

## Features

- **Multi-Platform Log Support**: Processes Windows Event Logs (JSON) and Linux syslog files
- **Detection Rules**: 6 built-in detection rules for common attack patterns:
  - R1: Brute force attacks
  - R2: Privilege escalation attempts
  - R3: Suspicious process execution
  - R4: Unauthorized admin account creation
  - R5: Lateral movement across hosts
  - R6: Security service tampering
- **Web Dashboard**: Real-time monitoring and visualization
- **Automated Reports**: HTML, CSV, and text summary reports
- **Docker Support**: Easy deployment with Docker Compose

## Quick Start

### Local Installation

1. Clone the repository:
```bash
git clone https://github.com/yourusername/SIEM_loganalysis.git
cd SIEM_loganalysis
```

2. Install dependencies:
```bash
pip install -r requirements.txt
```

3. Initialize the database:
```bash
python -m siem_tool init --sample-data
```

4. Run the demo:
```bash
python demo.py
```

5. Start the dashboard:
```bash
python -m siem_tool dashboard
```

Open http://localhost:5000 to view the dashboard.

### Docker Deployment

1. Clone the repository:
```bash
git clone https://github.com/yourusername/SIEM_loganalysis.git
cd SIEM_loganalysis
```

2. Start with Docker Compose:
```bash
docker-compose up -d
```

The dashboard will be available at http://localhost:5000.

## Usage

### Command Line Interface

```bash
# Initialize database and directories
python -m siem_tool init

# Ingest log files
python -m siem_tool ingest

# Run detection rules
python -m siem_tool detect

# Generate reports
python -m siem_tool report

# View statistics
python -m siem_tool stats

# Start web dashboard
python -m siem_tool dashboard
```

### Input Log Formats

**Windows Event Logs** (JSON format):
- Place `.json` files in `input/windows/`
- Supports Windows Event Log JSON exports

**Linux System Logs**:
- Place `.log` files in `input/linux/`
- Supports syslog, auth.log, and similar formats

### Detection Rules

Rules are defined in YAML format in the `rules/` directory. Each rule specifies:
- Conditions to match
- Severity level (low, medium, high)
- Threshold and time window
- Remediation guidance

## Project Structure

```
├── siem_tool/           # Main application package
├── rules/              # Detection rule definitions
├── input/              # Log file input directories
├── reports/            # Generated reports
├── data/               # Database storage
├── config.yaml         # Configuration file
├── requirements.txt    # Python dependencies
└── docker-compose.yml  # Docker deployment
```

## Configuration

Edit `config.yaml` to customize:
- Database location
- Input/output directories
- Dashboard settings
- Logging configuration

## Development

This project was developed as a learning exercise in cybersecurity and log analysis. It demonstrates:
- Log parsing and normalization
- Rule-based detection systems
- Data visualization
- Security monitoring concepts

## Requirements

- Python 3.8+
- SQLite3
- Flask
- pandas
- matplotlib
- PyYAML

## License

MIT License - see LICENSE file for details.

## Contributing

This is a learning project, but feedback and suggestions are welcome through issues and pull requests.
