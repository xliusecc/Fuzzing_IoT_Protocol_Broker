const { MqttDecoder } = require('mqtt-codec');

// Read input from stdin
let input = '';

process.stdin.setEncoding('utf-8');
process.stdin.on('data', (chunk) => {
    input += chunk;
});

process.stdin.on('end', () => {
    // Convert the hex string to a Buffer
    const hexBuffer = Buffer.from(input.trim(), 'hex');

    // Initialize MQTT decoder
    const decoder = new MqttDecoder();
    decoder.version = 5;
    // Parse the hexBuffer
    decoder.push(hexBuffer);
    let packet;
    while (packet = decoder.parse()) {

        if (packet.d) {
            packet.d = packet.d.toString();
        }

        // if (packet.p) {
        //     // console.log({"p": "packet.p"});
        //     if (packet.p["22"].type === 'Buffer') {
        //         packet.p["22"].data = Buffer.from(packet.p["22"].data).toString();
        //         console.log(JSON.stringify(packet));
        //         // packet.p.data = packet.p.data.toString();
        //
        //     }
        // }
        // if (packet.p) {
        //     for (let key in packet.p) {
        //         if (packet.p[key].type === 'Buffer') {
        //             packet.p[key] = Buffer.from(packet.p[key].data).toString();
        //             // packet.p[key].data = Buffer.from(packet.p[key].data).toString();
        //             // packet.p[key].data = packet.p[key].data.toString();
        //         }
        //     }
        // }

        // if (packet.p) {
        //     for (let key in packet.p) {
        //         if (packet.p[key].type === 'Buffer') {
        //             packet.p[key].data = Buffer.from(packet.p[key].data).toString();
        //             // packet.p[key].data = packet.p[key].data.toString();
        //         }
        //     }
        // }

        // if (packet.properties.authenticationData){
        //     packet.properties.authenticationData = packet.properties.authenticationData.toString();
        // }
        //
        // if (packet.password) {
        //     packet.password = packet.password.toString();
        // }

        console.log(JSON.stringify(packet));
    }
});