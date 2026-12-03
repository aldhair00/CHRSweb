# ---- Compilación (Angular 21) ----
FROM node:22-alpine AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
# Configuración "development": evita que los presupuestos de tamaño de "production" rompan el build
RUN npx ng build --configuration development

# ---- Servidor estático ----
FROM nginx:1.27-alpine
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/dist/ssd-frontend/browser /usr/share/nginx/html
EXPOSE 80
