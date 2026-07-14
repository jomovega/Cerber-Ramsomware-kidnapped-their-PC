# Cerber Ramsomware kidnapped their PC

<div align="justify">Una de las cosas que más me gustan hacer como parte de mi trabajo es investigar y hacer cuentas. No me gustan las matemáticas, pero mi cabeza se pone a echar números cuando hay algo que me interesa o cuando se me pone un porblema por delante. Soy de ese tipo de personas que le das un poco de hilo y empieza a tirar y tirar hasta que llegas a donde quieres llegar. Por eso quizás me atrae la idea de analizar datos o logs y tratar de descubrir qué es lo que ha hecho el malo y cómo (o cómo el malo se ha cargado a alguien).

Es por este motivo que BOTSv1 me ha gustado mucho. Sobre todo este segundo escenario, donde un trabajador se ha encontrado un USB en el parking del curro y ha tenido la genial idea de enchufarlo a su ordenador corporativo y ver lo que hay dentro. Justo lo que hay que hacer en estos casos.

Al igual que con el primer escenario, voy a realizar un walkthrough detallando poco a poco el proceso de pensamiento que he seguido y voy a explicar algunos conceptos que pueden no ser de conocimiento básico para aquellos que están empezando en esto y quieren tener más idea. Sé que es una lectura densa, por ello pido perdón a los que os llegue a aburrir, pero si esto le sirve a alguien para aprender y no sólo resolver, pues oye, mira.

Venga, comencemos.

***

## Q0: What was the most likely IPv4 address of we8105desk on 24AUG2016?

Como con el escenario anterior, lo primero por lo que nos preguntan es por la IP del dispositivo afectado en el momento de los hechos. En un entorno corporativo donde los equipos obtienen su IP por DHCP esta pregunta es muy lógica. A final de cuentas, es necesario tener un punto de inicio sobre el que luego ir desarrollando.

Las primeras ideas que se nos pueden venir a la cabeza son los stream de DHCP y de DNS. El primero, por razones obvias; el segundo, porque en el del DHCP no veremos nada y diremos "bueno, busco por el nombre del equipo y miro el registro DNS". Ambas buenas ideas en principio, pero que no llevan a nada.

El problema de este razonamiento está en que stream:dhcp y stream:dns son registros de máquinas externas a we8105desk, por lo tanto hay datos que tenemos que tener en cuenta para poder filtrar bien. La alternativa, y quizás mejor idea, es verlo no desde el punto de vista de la red, si no desde el punto de vista del host.

_**Sysmon**_ y _**WinEventLogs**_ registran lo que pasa DESDE el ordenador, por lo que cualquier cosa que haga el ordenador que quiera salir al exterior tendrá la información que buscamos. 

*Query:* 
```
index=botsv1 sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=3 we8105desk
| stats count by src_ip
| sort - count
```

El EventCode 3 nos dice el número de conexiones que ha realizado el equipo y, como es lógico, un dato necesario para cualquier conexión de red es la IP de destino y la de origen, por lo que nos viene como anillo al dedo.

Como la pregunta nos dice "cuál es la más probable", pues imaginamos que será la que más veces aparezca en los logs, que es la _192.168.250.100_.

<img width="1869" height="794" alt="image" src="https://github.com/user-attachments/assets/136afee8-e05c-4b1e-b9de-39faa138b9b4" />

Como adelanto a la Q6, decir que hay eventos que llevan directamente a dos servidores distintos. Uno es un File Server y el otro el DNS. Ahondaré más en esto en su momento.

***

## Q1: Amongst the Suricata signatures that detected the Cerber malware, which one alerted the fewest number of times? Submit ONLY the signature ID value as the answer.

Aquí la pregunta tiene toda la información que necesitamos realmente. Hay que buscar el signature ID de las alertas de Cerber en los logs de Suricata. Con esto la query sale sola.

```
index=botsv1 sourcetype="suricata" Cerber 
| stats count by alert.signature_id
| sort by count
```

En este caso obtenemos 5 resultados y vemos que dos de ellos se repiten un par de veces y el otro sólo una, por lo que nuestra respuesta está clara: _2816763_

<img width="1867" height="522" alt="image" src="https://github.com/user-attachments/assets/611c8d02-30bf-4c8a-8c8e-e9502e402e54" />

Esta pregunta es más comprender los campos de los cuales se componen los logs de Suricata que conocimiento técnico puro como tal, por lo que poco se puede explicar. El buscar qué significa el alert signature ID lo dejo a tú discreción, por si quieres saciar tu curiosidad.

***

## Q2: What fully qualified domain name (FQDN) does the Cerber ransomware attempt to direct the user to at the end of its encryption phase?

Como en todos los ataques, cuando se infecta un equipo, este se conecta con un servidor C2. Es decir, sale al exterior. Como sale al exterior, conexión http. Dónde debemos dar el primer vistazo lo tenemos claro entonces. El problema está en que aquí poco vamos a poder encontrar al salirnos los resultados que nos salen (que son una pechá).

La pista está en que nos piden un _FQDN_, es decir, un nombre de dominio. El cual tiene asignada una dirección IP. Ergo tenemos que buscar en los logs del DNS y ver las peticiones que ha hecho el equipo. En definitiva, tenemos que buscar las queries de los registros A del servidor DNS, que tratarán de traducir el FQDN a una IP a la cual el equipo se pueda conectar.

*Query:* 
```
index=botsv1 sourcetype="stream:dns" src_ip="192.168.250.100" date_mday="24" query_type{}="A" NOT (dest_ip="224.0.0.252" OR query{}="*microsoft*" OR query{}="*wayne*" )
| table dest_ip query{}
```

Yo he filtrado MUCHÍSIMO los resultados para que la foto quede bonita, pero todas las exclusiones son omisibles y se puede leer sin problema el resultado de la query.

<img width="1586" height="930" alt="image" src="https://github.com/user-attachments/assets/667267cd-f8c7-4fc4-966c-722b1efea09b" />

De aquí tenemos dos resultados que llaman poderosamente la atención: _solidaritedeproximite.org_ y _cerberhhyed5frqa.xmfir0.win_. La respuesta te digo ya que es la segunda: al final de cualquier ataque de ransom quieres guiar a la víctima al lugar donde debe pagar el rescate. En mi query esto no queda del todo claro, pero si en la tabla muestras la variable _time te debe quedar claro. Te recomiendo quedarte con el otro FQDN, porque es necesario para unas cuantas preguntas más adelante.

***

## Q3: What was the first suspicious domain visited by we8105desk on 24AUG2016?

Told 'ya.

También puedes buscar en el stream:http y buscar por solidarite.

***

## Q4: During the initial Cerber infection a VB script is run. The entire script from this execution, pre-pended by the name of the launching .exe, can be found in a field in Splunk. What is the length of the value of this field?

Esta pregunta requiere que se tenga claro lo que está pasando. Tenemos un pen que se ha pinchado en un ordenador y se ha abierto lo que hay dentro. Este realiza una conexión con un C2 y hace sus cosas (que más adelante veremos lo que es). Este dato es importante: se abre un archivo. La apertura de un archivo significa que se crea un proceso. ¿Qué podemos usar para ver qué procesos se han creado? 

_Query:_ 
```
index=botsv1 sourcetype="xmlwineventlog:microsoft-windows-sysmon/operational" EventCode=1 host=we8105desk .exe
| eval length=len(ParentCommandLine)
| table _time ParentCommandLine length
| sort - length
```

<img width="1873" height="739" alt="image" src="https://github.com/user-attachments/assets/0b701f35-2bfe-497c-b8c6-e532f421686d" />

Esta query ayuda sobre todo a extraer la info del campo Parent Command Line y mostrarla por pantalla. Al ser un campo con muchos caracteres al haber corrido el script, pues nos ayuda a filtrarlo sobre el resto para poder analizar mejor lo que ha hecho.

Sea como fuere, tu respuesta es _4490_.

***

## Q5: What is the name of the USB key inserted by Bob Smith?

Los logs de winregistry nos pueden dar el nombre de las piezas de hardware. Esto en concreto lo podemos ver bajo el HKLM (HKey Local Machine). 

*Query:* 
```
index=botsv1 sourcetype="winregistry" friendlyname
```
<img width="1871" height="810" alt="image" src="https://github.com/user-attachments/assets/54e8a54a-2ec2-4918-b0b7-dc651ba8f2a7" />

Si desplegamos cualquiera de los dos eventos, podremos ver en el campo "data" (el último) que el nombre del USB es _MIRANDA_PRI_

Poco más. Es una pregunta enfocada a que sepas que puedes conocer el nombre de un dispositivo de almacenamiento con las HKey.

***

## Q6: Bob Smith's workstation (we8105desk) was connected to a file server during the ransomware outbreak. What is the IPv4 address of the file server?

¿Te acuerdas cuando te dije "uno es un File server y el otro un DNS"? La IP del DNS tienes que saberla ya de la Q2. Es la que sale en la tabla. Eso deja al otro contendiente como nuestro File Server.

Si de todas formas lo quieres corroborar (y me parece una idea muy acertada el no dar las cosas por hecho), basta con buscar en el stream:smb.

_Query:_
```
index=botsv1 sourcetype="stream:smb" src_ip="192.168.250.100"
| stats count by dest
```

<img width="1879" height="483" alt="image" src="https://github.com/user-attachments/assets/fd793c36-233a-40ef-b355-009a6807ae5d" />

Con esto veremos dos IP: la de nuestro ordenador y la de un servidor, el _192.168.250.20_.

***

## Q7: How many distinct PDFs did the ransomware encrypt on the remote file server?

_Query:_
```
index=botsv1 sourcetype="WinEventLog:Security" host="we9041srv" EventCode="5145" .pdf Source_Address="192.168.250.100"
| stats dc(Relative_Target_Name) as PDFs
```

Para poder encriptar, primero debe tener permisos para poder acceder a dichos archivos eso es lo que se registra en los logs de Windows como el evento con código 5145. Sabiendo eso, conocido el host (tenemos la IP de la pregunta anterior. Podemos buscar el nombre del host) y sabiendo que nos piden que busquemos los .pdf, la query queda como hemos visto arriba. "dc()" se refiere a "distinct count", algo así como el UNIQUE de SQL.

<img width="1315" height="384" alt="image" src="https://github.com/user-attachments/assets/befb0a1e-86e6-4f0e-aa7f-889a93930891" />

_257_

***

## Q8: The VBscript found in question 204 launches 121214.tmp. What is the ParentProcessId of this initial launch?

En Q4 ya vimos con Sysmon un script que se dedicaba a hacer sus cosas entre las cuales estaba la creación de procesos. Aquí es lo típico, se corre el script, se hacen cosas con el cmd y el ordenador se convierte en el juguete del malo. Así que nosotros tenemos que buscar justo eso, el momento en el que se abre el cmd y ver qué proceso se dio antes.

La query de la Q4 nos sirve de base. Con unas ligeras modificaciones podemos obtener el resultado que deseamos.

_Query:_
```
index=botsv1 sourcetype="xmlwineventlog:microsoft-windows-sysmon/operational" host="we8105desk" EventCode="1" 121214.tmp
| table _time ParentCommandLine ParentProcessId CommandLine ProcessId
| sort _time
```

Por norma general, ordenar por tiempo es muy recomendable. Más que nada por tener clara la secuencia. Yo diría que aquí es prácticamente obligatorio para entender el orden en el que pasaron las cosas para no llegar a error.

<img width="1897" height="562" alt="image" src="https://github.com/user-attachments/assets/4df0d7b3-1b16-464a-bd03-a13a690e3b89" />

De esta forma, el orden queda muy claro: en el segundo evento es donde se corre el script susodicho y se corre el proceso que luego será el padre del archivo .tmp. La respuesta por tanto es _3968_.

***

## Q9: The Cerber ransomware encrypts files located in Bob Smith's Windows profile. How many .txt files does it encrypt?

_Query:_
```
index=botsv1 sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" host=we8105desk EventCode=2 TargetFilename="C:\\Users\\bob.smith.WAYNECORPINC\\*.txt"
| stats dc(TargetFilename)
```

Parecido a Q7, solo que aquí debemos entender un poco cómo funciona Cerber o al menos ser capaces de formular una hipótesis sobre cómo funciona. Como está encriptando archivos, al final está creando archivos nuevos. Por eso el EventCode con el que filtramos es el 2. 

<img width="1558" height="545" alt="image" src="https://github.com/user-attachments/assets/0cc7e637-0789-406c-96a1-a0e5b899f43e" />

Sin el EventCode llegamos al mismo resultado _406_, pero porque el dataset es así. En un entorno en producción, sin el filtro acabaríamos teniendo muchísimo ruido. 

***

## Q10: The malware downloads a file that contains the Cerber ransomware cryptor code. What is the name of that file?

Ya sabemos de preguntas anteriores (Q3) que hay una web extraña que nos ha llamado la atención

<img width="1066" height="817" alt="image" src="https://github.com/user-attachments/assets/6ccbd43a-b2a3-4fe1-a70a-8ab2bfad7f81" />

_Query:_
```
index=botsv1 sourcetype="stream:http" src_ip="192.168.250.100" date_mday="24"
| table _time dest url
| sort _time
```

Si te quieres quitar la paja, haz un NOT uri="*microsoft*" y listo. Pero vaya, que el archivo es el que se llama _mhtr.jpg_

***

## Q11: Now that you know the name of the ransomware's encryptor file, what obfuscation technique does it likely use?

_Steganography_. 
Es una técnica muy chula que en resumidas cuentas sirve para ocultar información en otro archivo de aspecto inocente. Si te interesa el tema, te dejo que busques la explicación por tu cuenta. No tiene desperdicio. Como pista te digo que tiene que ver con los bits menos significativos del código RGB.

Ahora, con respecto a por qué sé que es la respuesta: si analizamos en los logs de suricata el tipo de archivo que se ha descargado el ordenador, podemos ver que hay algo extraño.

*Query:*
```
index=botsv1 sourcetype="suricata" src_ip="192.168.250.100" date_mday="24" mhtr.jpg
| table _time, http.http_content_type http.url
| sort _time
```

<img width="1644" height="470" alt="image" src="https://github.com/user-attachments/assets/c6c08f45-5931-445a-8ebf-e3ce6f2ab526" />

¿Un archivo .jpg que aparece como un archivo de texto/html? Mh... Raruro. 

</div>
