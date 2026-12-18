import os

os.environ["DATABASE_URL"] = "sqlite://"
os.environ["JWT_SECRET"] = "valor-apenas-para-testes-" + "x" * 32
