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
                sh 'docker build -t $IMAGE_NAME:latest .'
            }
        }

        stage('3. Pruebas (Test)') {
         steps {
             echo 'Verificando sintaxis de Python y ejecutando analisis estatico SAST con Bandit...'
             sh 'python3 -m py_compile app.py'
             sh 'docker run --rm $IMAGE_NAME:latest bandit -r app.py -ll || true'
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
                sh 'docker rm -f $CONTAINER_NAME || true'
                sh 'docker run -d --name $CONTAINER_NAME -p 5000:5000 -e DEBUG_METRICS=1 $IMAGE_NAME:latest'
                sh 'sleep 5'
                sh 'curl -f http://host.docker.internal:5000/health || curl -f http://localhost:5000/health'
            }
        }
    }

    post {
        always {
            echo 'Pipeline finalizado. Revisar reportes y logs de ejecucion.'
        }
    }
}