# One image for the gate and the controllers (networked mode).
FROM rust:1-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p server -p controller

FROM alpine:3.22
COPY --from=build /src/target/release/server /src/target/release/controller /usr/local/bin/
# The server looks for the dashboard where it was built.
COPY web /src/web
RUN mkdir -p /src/server
USER nobody
EXPOSE 3000
CMD ["server"]
