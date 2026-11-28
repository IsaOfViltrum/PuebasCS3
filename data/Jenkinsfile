pipeline {
    agent any

    environment {
        IMAGE_NAME = "tiendasegura"
        CONTAINER_NAME = "tiendasegura-prod"
    }

    stages {
        stage('1. Checkout') {
            steps {
                echo 'Obteniendo codigo fuente del proyecto...'
            }
        }

        stage('2. Construccion (Build)') {
            steps {
                echo 'Construyendo imagen Docker de TiendaSegura...'
                bat "docker build -t %IMAGE_NAME%:latest ."
            }
        }

        stage('3. Pruebas (Test)') {
            steps {
                echo 'Verificando sintaxis de Python y dependencias...'
                bat "python -m py_compile app.py"
            }
        }

        stage('4. Pruebas de Seguridad (DAST)') {
            steps {
                echo 'Etapa reservada para escaneo automatizado con OWASP ZAP'
            }
        }

        stage('5. Despliegue (Deploy)') {
            steps {
                echo 'Desplegando contenedor en entorno de produccion local...'
                bat "docker rm -f %CONTAINER_NAME% 2>nul || exit /b 0"
                bat "docker run -d --name %CONTAINER_NAME% -p 5000:5000 -e DEBUG_METRICS=1 %IMAGE_NAME%:latest"
                bat "timeout /t 5 /nobreak > nul"
                bat "curl -f http://localhost:5000/health"
            }
        }
    }

    post {
        always {
            echo 'Pipeline finalizado. Revisar reportes y logs de ejecucion.'
        }
    }
}