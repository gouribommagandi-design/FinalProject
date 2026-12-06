FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN python train_model.py
EXPOSE 8501
# set ADMIN_INITIAL_PASSWORD / SMTP_* / OPENAI_API_KEY as environment variables, never in the image
CMD ["streamlit", "run", "app.py", "--server.address=0.0.0.0"]
