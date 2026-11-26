# Release Notes - Version 4.0.0

**Release Date:** October 15, 2026

## Overview

Version 4.0.0 is a major release that introduces PostgreSQL support alongside the existing MySQL database backend. This release includes comprehensive testing configurations, SSL/TLS support for database connections, and improved database connection pool management.

---

## New Features

### PostgreSQL Database Support (RT #449)
- Added full PostgreSQL support as an alternative database backend
- Added PostgreSQL-related configuration options
- Implemented `psycopg_pool` connection pool for efficient PostgreSQL connection management
- Added dependencies required for PostgreSQL connectivity
- Corrected configuration key mappings

### Enhanced Testing Infrastructure (RT #450)
- Added `.env.test.example` file with template configuration (without sensitive credentials)
- Implemented comprehensive test configuration for database-related testing
- Added PostgreSQL test examples to README documentation
- Added MySQL connection pool size testing capabilities
- Introduced `mypool_size` configuration parameter for MySQL connection pool optimization
- Enabled test execution via PowerShell terminal and MS VS Code testing extension

### SSL/TLS Support (RT #448)
- Implemented SSL/TLS support for MySQL database connections
- Implemented SSL/TLS support for PostgreSQL database connections
- Added folder structure for SSL certificates management
- Improved security for database communication

---

## Improvements

### Database Configuration
- Renamed MySQL options to use consistent `my` prefix for better organization
- Optimized MySQL connection pool management with configurable pool size
- Enhanced PostgreSQL connection pooling with dedicated connection pool parameters

### Documentation
- Added PostgreSQL test environment documentation to README
- Added PostgreSQL test examples to README
- Updated documentation with database test execution instructions

### Code Quality
- Improved configuration key naming conventions
- Enhanced test coverage for database connectivity scenarios
- Added configuration validation through test cases

---

## Commits

| Hash | Author | Date | Description |
|------|--------|------|-------------|
| cf4af22 | imc | 2026-10-15 | RT #448: Ignored folder certsd. |
| eced371 | imc | 2026-10-13 | RT #448: Add SSL support for MySQL and PostgreSQL database connections |
| ec69550 | imc | 2026-10-11 | RT #450: Added .env.test.example file without any real password or public host. |
| 7e1d890 | imc | 2026-10-11 | RT #450: Added test configuration so as to execute database related tests that require real database servers. The executions is available from ps1 terminal or by MS VS Code testing extension. |
| 01dc718 | imc | 2026-10-11 | RT #450: Add PostgreSQL test example to README |
| 0e526bb | imc | 2026-10-11 | RT #450: Document database test environment in README |
| 840f0b9 | imc | 2026-10-11 | RT #450: Add tests for MySQL connection pool size |
| 8f6d190 | imc | 2026-10-11 | RT #450: Add mypool_size to MySQL test config |
| 4708813 | imc | 2026-10-11 | RT #450: Use mypool_size for MySQL connection pool |
| a5e3c63 | imc | 2026-10-11 | RT #449: Renamed MySQL options to use my prefix |
| 249661e | imc | 2026-10-11 | RT #449: Use psycopg_pool connection pool for PostgreSQL |
| 0064fdd | imc | 2026-10-11 | RT #449: Added PostgreSQL support |
| b7992a5 | imc | 2026-10-11 | RT #449: Corrected a key. |
| 9b07128 | imc | 2026-10-11 | RT #449: Added PostgreSQL related configuration. |
| 45e55ea | imc | 2026-10-11 | RT ##449: Changed version to 4.0.0 |
| 6a054e2 | imc | 2026-10-11 | RT #449: Added dependencies for PostgreSQL support. |

---

## Migration Guide

### From 3.5.0 to 4.0.0

#### Database Configuration
If you are upgrading from 3.5.0, please note the following changes:

1. **MySQL Configuration Updates**
   - MySQL configuration options now use the `my` prefix convention
   - Update your configuration files to use the new naming scheme

2. **PostgreSQL Support (Optional)**
   - PostgreSQL is now available as a database backend option
   - Install PostgreSQL dependencies if you plan to use PostgreSQL
   - Configure PostgreSQL connection parameters in your `.env` file

3. **Connection Pool Configuration**
   - MySQL connection pool size can now be configured via `mypool_size` parameter
   - PostgreSQL uses `psycopg_pool` for connection pooling

#### SSL/TLS Configuration
- SSL/TLS support is now available for both MySQL and PostgreSQL connections
- Configure SSL certificates in the designated `certs` folder
- Update your database connection strings to include SSL parameters if desired

#### Testing
- Use the provided `.env.test.example` as a template for test configuration
- Create your own `.env.test` file with real database credentials for local testing
- Run tests via PowerShell terminal or MS VS Code testing extension

---

## Breaking Changes

None. This release is backward compatible with 3.5.0.

---

## Known Issues

None reported at this time.

---

## Support

For questions, issues, or contributions, please refer to the project documentation and GitHub repository.

---

**Total Commits:** 16  
**Contributors:** imc  
**Release Period:** October 8-15, 2026
