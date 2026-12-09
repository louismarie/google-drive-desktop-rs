#![forbid(unsafe_code)]

//! Differential parity harness library and stateful in-process HTTP Google Drive API v3 mock server.

pub mod mock_server;

pub use mock_server::LiveMockDriveServer;
