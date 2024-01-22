const mqtt = require('mqtt-packet');
const opts = { protocolVersion: 5 }; // default is 4. Usually, opts is a connect packet
const parser = mqtt.parser(opts);

// Read input from stdin
let input = '';

process.stdin.setEncoding('utf-8');
process.stdin.on('data', (chunk) => {
    input += chunk;
});

process.stdin.on('end', () => {
    // Convert the hex string to a Buffer
    const hexBuffer = Buffer.from(input.trim(), 'hex');

    // Synchronously emit the parsed packets
    parser.on('packet', packet => {
        // Convert Buffer fields to strings
        if (packet.will.payload) {
            packet.will.payload = packet.will.payload.toString();
        }

        if (packet.properties.authenticationData){
            packet.properties.authenticationData = packet.properties.authenticationData.toString();
        }

        if (packet.password) {
            packet.password = packet.password.toString();
        }
        // console.log(packet);
        console.log(JSON.stringify(packet));
    });

    // Parse the hexBuffer
    const bytesRead = parser.parse(hexBuffer);

    // console.log(`Bytes left in the parser: ${hexBuffer.length - bytesRead}`);
});

