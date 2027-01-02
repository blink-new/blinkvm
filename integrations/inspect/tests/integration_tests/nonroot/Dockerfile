# As Inspect's own non-root Docker check config: a user with uid 1111 and a home others can enter.
FROM python:3.12-slim-bookworm
RUN useradd --create-home --uid 1111 nonroot
USER nonroot
WORKDIR /home/nonroot
