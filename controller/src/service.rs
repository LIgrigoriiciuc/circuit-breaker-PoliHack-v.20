//! Modbus requests, answered from the fleet.

use std::future;
use std::sync::{Arc, Mutex};

use tokio::net::TcpListener;
use tokio_modbus::server::tcp::{accept_tcp_connection, Server};
use tokio_modbus::server::Service;
use tokio_modbus::{ExceptionCode, Request, Response, SlaveRequest};

use crate::fleet::Fleet;

#[derive(Clone)]
struct Controllers(Arc<Mutex<Fleet>>);

impl Service for Controllers {
    type Request = SlaveRequest<'static>;
    type Response = Response;
    type Exception = ExceptionCode;
    type Future = future::Ready<Result<Response, ExceptionCode>>;

    /// Handles ONE request, both reads and writes. `slave` is the unit ID,
    /// which is the store number.
    fn call(&self, request: Self::Request) -> Self::Future {
        let SlaveRequest { slave, request } = request;
        let mut fleet = self.0.lock().unwrap();
        future::ready(match request {
            // READ: settings (setpoint, defrost...).
            Request::ReadHoldingRegisters(start, count) => fleet
                .read_holding(slave, start, count)
                .map(Response::ReadHoldingRegisters),
            // READ: measurements (sensor temperature, compressor power...).
            Request::ReadInputRegisters(start, count) => fleet
                .read_input(slave, start, count)
                .map(Response::ReadInputRegisters),
            // WRITE: change one setting.
            Request::WriteSingleRegister(address, value) => fleet
                .write_holding(slave, address, &[value])
                .map(|()| Response::WriteSingleRegister(address, value)),
            // WRITE: change several settings in a row (the gate uses this one).
            Request::WriteMultipleRegisters(start, values) => fleet
                .write_holding(slave, start, &values)
                .map(|()| Response::WriteMultipleRegisters(start, values.len() as u16)),
            // Any other kind of request is refused.
            _ => Err(ExceptionCode::IllegalFunction),
        })
    }
}

/// Serves Modbus TCP until the listener fails. It neither reads nor writes
/// itself: it accepts connections and sends each request to `call` above.
pub async fn serve(listener: TcpListener, fleet: Arc<Mutex<Fleet>>) -> std::io::Result<()> {
    let controllers = Controllers(fleet);
    let on_connected = |stream, address| {
        let controllers = controllers.clone();
        async move { accept_tcp_connection(stream, address, |_| Ok(Some(controllers.clone()))) }
    };
    Server::new(listener)
        .serve(&on_connected, |error| {
            eprintln!("Modbus connection: {error}")
        })
        .await
}

#[cfg(test)]
mod tests {
    use tokio_modbus::client::{tcp, Reader, Writer};
    use tokio_modbus::slave::{Slave, SlaveContext};

    use super::*;
    use plant::registers::holding;

    #[tokio::test]
    async fn a_client_can_read_and_write_over_tcp() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(serve(listener, Arc::new(Mutex::new(Fleet::new()))));

        let mut client = tcp::connect_slave(address, Slave(5)).await.unwrap();
        client
            .write_multiple_registers(holding::DEFROST, &[1, 0])
            .await
            .unwrap()
            .unwrap();
        let read = client.read_holding_registers(holding::DEFROST, 1).await;
        assert_eq!(read.unwrap().unwrap(), [1]);

        client.set_slave(Slave(99));
        let read = client.read_input_registers(0, 1).await.unwrap();
        assert_eq!(read, Err(ExceptionCode::GatewayTargetDevice));
    }
}
