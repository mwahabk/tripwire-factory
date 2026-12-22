# Running Exposure (stage 1)

Build and start (from this folder):

    docker build -t exposure . && docker run --rm -e PORT=8080 -p 8080:8080 -v exposure-data:/data exposure

`GET http://localhost:8080/health` answers 200 once it is ready. State is a journal in `/data`;
without `-v` it lives in the container's own disk and survives `docker restart`. The image needs
no network at run time (Python standard library only).

Local run without Docker: `DATA_DIR=./data PORT=8080 python3 -m app.main`.
