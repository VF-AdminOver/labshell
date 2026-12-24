FROM grading-elf:0.1
USER root
COPY data/ /sandbox/
RUN mkdir -p /sandbox/student && chown -R ubuntu:ubuntu /sandbox && chmod 755 /sandbox
USER ubuntu
WORKDIR /sandbox
