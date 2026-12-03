FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1
WORKDIR /app
RUN useradd --system --uid 10002 siem && mkdir -p /data && chown siem:siem /data
COPY siem.py dashboard.html lab.py ioc.txt ./
COPY tests ./tests
USER siem
EXPOSE 8081
CMD ["python", "siem.py"]
