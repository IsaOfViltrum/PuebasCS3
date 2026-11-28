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

        stage('3. Pruebas (Test y SAST)') {
            steps {
                echo 'Verificando sintaxis de Python y ejecutando analisis estatico SAST con Bandit...'
                sh 'python3 -m py_compile app.py'
                sh 'docker run --rm $IMAGE_NAME:latest bandit -r app.py -ll || true'
            }
        }

        stage('4. Despliegue (Deploy)') {
            steps {
                echo 'Desplegando contenedor en entorno de produccion local...'
                sh 'docker rm -f $CONTAINER_NAME || true'
                sh 'docker run -d --name $CONTAINER_NAME -p 5000:5000 -e DEBUG_METRICS=1 $IMAGE_NAME:latest'
                sh 'sleep 5'
                sh 'curl -f http://host.docker.internal:5000/health || curl -f http://localhost:5000/health'
            }
        }

        stage('5. Pruebas de Seguridad (OWASP ZAP)') {
            steps {
                echo 'Ejecutando escaneo DAST automatizado con OWASP ZAP...'
                sh '''
                    mkdir -p zap_reports
                    docker volume create zap_wrk || true
                    docker rm -f zap-scanner || true
                    docker run --name zap-scanner --user root -v zap_wrk:/zap/wrk:rw ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t http://host.docker.internal:5000 -r zap_report.html || true
                    docker cp zap-scanner:/zap/wrk/zap_report.html zap_reports/zap_report.html
                    docker rm -f zap-scanner || true
                '''
            }
        }
    }

    post {
        always {
            archiveArtifacts artifacts: 'zap_reports/zap_report.html', allowEmptyArchive: true
            echo 'Pipeline finalizado. Reporte OWASP ZAP archivado y logs disponibles.'
        }
    }
}