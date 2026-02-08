# HyOffline
Patches the Hytale server to allow for offline players (inspired by online-fix.me)

## Usage
1. Download the latest release from the [releases](https://github.com/Ran-Mewo/HyOffline/releases) page.
2. Place the HyOffline.jar in the same directory as the HytaleServer.jar.
2. Run the server with the following JVM arguments:
```
java -javaagent:HyOffline.jar -jar HytaleServer.jar --assets PathToAssets.zip --auth-mode offline
```
> *Remember to replace `PathToAssets.zip` with the actual path to your Hytale's asset archive!*\
> **Note**: It'll still say to do `/auth`, I'm just too lazy to remove it so feel free to ignore the message.
