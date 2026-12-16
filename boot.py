from mfrc522 import MFRC522
import machine
import os
import sys

# VID and PID of the USB device.
VID = 0x1430
PID = 0x0150

# USB endpoints used by the device.
EP_OUT = 0x02
EP_IN = 0x81

# USB device descriptor.
_desc_dev = bytes(
    [
        0x12,  # bLength
        0x01,  # bDescriptorType: Device
        0x00,
        0x02,  # USB version: 2.00
        0x00,  # bDeviceClass: vendor
        0x00,  # bDeviceSubClass
        0x00,  # bDeviceProtocol
        0x40,  # bMaxPacketSize
        VID & 0xFF,
        VID >> 8 & 0xFF,  # VID
        PID & 0xFF,
        PID >> 8 & 0xFF,  # PID
        0x00,
        0x01,  # bcdDevice: 1.00
        0x01,  # iManufacturer
        0x02,  # iProduct
        0x00,  # iSerialNumber
        0x01,  # bNumConfigurations: 1
    ]
)

# USB configuration descriptor.
_desc_cfg = bytes(
    [
        # Configuration Descriptor.
        0x09,  # bLength
        0x02,  # bDescriptorType: configuration
        0x29,
        0x00,  # wTotalLength: 32
        0x01,  # bNumInterfaces
        0x01,  # bConfigurationValue
        0x00,  # iConfiguration
        0x80,  # bmAttributes
        0xFA,  # bMaxPower
        # Interface Descriptor.
        0x09,  # bLength
        0x04,  # bDescriptorType: interface
        0x00,  # bInterfaceNumber
        0x00,  # bAlternateSetting
        0x02,  # bNumEndpoints
        0x03,  # bInterfaceClass
        0x00,  # bInterfaceSubClass
        0x00,  # bInterfaceProtocol
        0x00,  # iInterface
        # HID Descriptor
        0x09, # bLength
        0x21, # bDescriptor Type: HID
        0x11,
        0x01, # bcdHID
        0x00, # bCountryCode
        0x01, # bNumDescriptors
        0x22, # bDescriptorType
        0x1D, # wDescriptorLength
        0x00,
        # Endpoint IN1.
        0x07,  # bLength
        0x05,  # bDescriptorType: endpoint
        EP_IN,  # bEndpointAddress
        0x03,  # bmAttributes: interrupt
        0x40,
        0x00,  # wMaxPacketSize
        0x01,  # bInterval
        # Endpoint OUT1.
        0x07,  # bLength
        0x05,  # bDescriptorType: endpoint
        EP_OUT,  # bEndpointAddress
        0x03,  # bmAttributes: bulk
        0x40,
        0x00,  # wMaxPacketSize
        0x01,  # bInterval
    ]
)

# USB strings.
_desc_strs = {
    0x01: b"Activision",
    0x02: b"Spyro Porta",
    0x13: b"E0C912D24340",
}

report_desc = bytes([
    0x06, 0x00, 
    0xff, 0x09, 
    0x01, 0xa1, 
    0x01, 0x19, 
    0x01, 0x29, 
    0x40, 0x15, 
    0x00, 0x26, 
    0xff, 0x00, 
    0x75, 0x08, 
    0x95, 0x20,
    0x81, 0x00, 
    0x19, 0x01, 
    0x29, 0xff,
    0x91, 0x00, 
    0xc0,

])

statusCount = [0]
statusByte = [0x00]
previousCards = [[0], [0], [0]]
cardsJustChanged = [False, False, False]
LED = machine.Pin("LED", machine.Pin.OUT)

data = bytearray(32)
skylanderData = b''

def setSkylanderData():
    global skylanderData
    skylanderData = b''

    (stat, block0) = getNUID(0)
    if stat != reader.ERR and block0 is not None:
        NUID = block0[0:4]
    else:
        return True

    for i in range(64):
        keyA = decryptKeyA(i, NUID)

        (stat, readData) = reader.readBlock(previousCards[0], i, keyA)
        if stat == reader.OK and readData is not None:
            skylanderData += bytes(readData)


def getStatus():
    global statusByte

    (stat, tag_type) = reader.request(reader.REQIDL)

    if stat == reader.OK:
        # Check for up to 3 cards
        for i in range(1):
            (stat, uid) = reader.SelectTagSN(reader.PICC_ANTICOLL1 + (i * 2)) # Anticolls are incremented by 2
            if uid == previousCards[i]:
                continue
            if stat == reader.ERR:
                previousCards[i] = [0]
                cardsJustChanged[i] = True
            else:
                previousCards[i] = uid
                setSkylanderData()
                cardsJustChanged[i] = True

    statusByte[0] = 0x00

    for i in range(3):
        if previousCards[i] != [0]:
            statusByte[0] += (2 ** (1 + (i * 2))) #0_0_0_0_
    
        if cardsJustChanged[i] == True:
            statusByte[0] += 2 ** ((i * 2)) #_0_0_0_0
            cardsJustChanged[i] = False
    
    return statusByte

def getNUID(index):
    keyA = [0x4B, 0x0B, 0x20, 0x10, 0x7C, 0xCB]
    (stat, data) = reader.readBlock(previousCards[index], 0, keyA)
    if stat == reader.OK:
        return (stat, data)
    else:
        return (reader.ERR, None)

def computeDecryptAlgorithm(data):
    polynomial = 0x42F0E1EBA9EA3693
    initialRegisterValue = 2 * 2 * 3 * 1103 * 12868356821

    crc = initialRegisterValue
    for i in range(len(data)):
        crc ^= (data[i] << 40)
        for j in range(8):
            if crc & 0x800000000000:
                crc = (crc << 1) ^ polynomial
            else:
                crc <<= 1

    return crc & 0x0000FFFFFFFFFFFF

def decryptKeyA(sector, nuid):
    if sector == 0:
        return [0x4B, 0x0B, 0x20, 0x10, 0x7C, 0xCB]

    data = [nuid[0], nuid[1], nuid[2], nuid[3], sector]

    bigEndianCRC = computeDecryptAlgorithm(data)
    littleEndianCRC = 0

    for i in range(6):
        byte = (bigEndianCRC >> (i * 8) & 0xFF)
        littleEndianCRC += byte << ((5 - 1) * 8)

    return littleEndianCRC

# USB callback for when our custom USB interface is opened by the host.
def _open_itf_cb(interface_desc_view):
    print("_open_itf_cb", bytes(interface_desc_view))
    # Prepare to receive first data packet on the OUT endpoint.
    usbd.submit_xfer(EP_OUT, usbd_buf)

# USB callback for when a data transfer (IN or OUT) has completed.
def _xfer_cb(ep_addr, result, xferred_bytes):
    print("_xfer_cb", ep_addr, result, xferred_bytes)
    if ep_addr == EP_OUT:
        # Received data packet from the host, print it out.
        print(usbd_buf)
        # And then echo the data back to the host.
        usbd.submit_xfer(EP_IN, memoryview(usbd_buf)[:xferred_bytes])
    elif ep_addr == EP_IN:
        # Host got our data, prepare to receive the next data packet.
        usbd.submit_xfer(EP_OUT, usbd_buf)

def _control_xfer_cb(stage, memview):

    mem = bytes(memview)

    if mem[1] == 0x06 and stage == 1: # get report transfer

        if mem[2] != 0:
            if mem[2] == 33:
                return _desc_dev
            else:
                return report_desc
        else:
            if mem[3] == 33:
                return _desc_dev
            else:
                return report_desc
    

    if stage == 1:
        if mem[0] == 33:
            if mem[1] == 9:
                return data
            else:
                return True

        else:
            return True
        
        
    if stage == 2:
        if mem[0] == 33 and mem[1] == 9:
            return True
        else:
            return True
        
    if stage == 3:

        command = data[0:1]
        maybeCommand = data[0]

        if command == 'R':
            rResponse = b'R\x02\x1B'
            rResponse += b'\x00' * 29
            usbd.submit_xfer(EP_IN, rResponse)

        elif command == 'A':
            # Have not implemented activate and deactivate
            aResponse = b'A'
            aResponse += data[1:2]
            aResponse += b'\x00' * 30
            usbd.submit_xfer(EP_IN, aResponse)


        elif command == 'C':
            R = data[1:2]
            G = data[2:3]
            B = data[3:4]
            cResponse = data[0:4]
            cResponse += b'\x00' * 28
            usbd.submit_xfer(EP_IN, cResponse)

        elif command == 'J':
            jResponse = b'J'
            jResponse += b'\x00' * 31
            usbd.submit_xfer(EP_IN, jResponse)


        elif command == 'L':
            pass

        elif command == 'S':
            
            global statusCount

            sResponse = b'S'

            if type(reader) is MFRC522:
                sResponse += bytes(getStatus())

            else:
                sResponse += b'\x00'

            sResponse += b'\x00' * 3
            sResponse += bytes(statusCount)
            sResponse += b'\x01'
            sResponse += b'\x00' * 25

            if statusCount[0] == 255:
                statusCount[0] = 0
            else:
                statusCount[0] += 1

            usbd.submit_xfer(EP_IN, sResponse)

        elif command == 'Q':
            queryFinished = False
            qResponse = b'Q'
            index = data[1] % 0x10

            # DEBUGGGGGG
            if skylanderData:
                indexResponse = [index + 0x10]
                qResponse += bytes(indexResponse)
                qResponse += data[2:3]

                block = int(data[2])

                qResponse += skylanderData[block * 16 : (1 + block) * 16]

                qResponse += b'\x00' * 13

                usbd.submit_xfer(EP_IN, qResponse)
                queryFinished = True

            else:
                indexResponse = [index + 0x10]
                qResponse += bytes(indexResponse)
                qResponse += data[2:3]
                qResponse += b'\x00' * 29
                usbd.submit_xfer(EP_IN, qResponse)
                queryFinished = True
            # ----------------------------------------------

            if not queryFinished:
                LED.value(1)
                if ((statusByte[0] >> (index * 2)) % 2 == 1):
                    indexResponse = [index + 0x10]
                    qResponse += bytes(indexResponse)
                    qResponse += data[2:3]

                    block = int(data[2])

                    (stat, block0) = getNUID(index)
                    if stat != reader.ERR and block0 is not None:
                        NUID = block0[0:4]
                    else:
                        return True

                    keyA = decryptKeyA(block, NUID)

                    (stat, readData) = reader.readBlock(previousCards[index], block, keyA)

                    if stat != reader.ERR and readData is not None:
                        qResponse += bytes(readData)
                    else:
                        return True

                else:
                    qResponse += b'\x01'
                    qResponse += data[2:3]
                    qResponse += b'\x00' * 16

                
                qResponse += b'\x00' * 13
                usbd.submit_xfer(EP_IN, qResponse)

        elif command == "W":
            wResponse = b'W'
            wResponse += b'\x00'
            wResponse += data[2:3]
            wResponse += b'\x00' * 29

            block = data[2]

            dumpFile = b''
            with open("DarkWildfire.dump", "rb")as f:
                dumpFile = f.read()

            with open("DarkWildfire.dump", "wb") as file:
                fileData = b''
                for i in range(64):
                    if i != block:
                        fileData += bytes(dumpFile[(16 * block) : (16 + (16 * block))])
                    else:
                        for i in range(16):
                            fileData += data[(3 + i) : (4 + i)]

                file.write(fileData)
            usbd.submit_xfer(EP_IN, wResponse)

        elif command == 'M':
            mResponse = b'M'
            mResponse += b'\x01'
            mResponse += b'\x00' * 30
            usbd.submit_xfer(EP_IN, mResponse)

# USB data buffer, for IN and OUT transfers.
usbd_buf = bytearray(64)

# Switch the USB device to our custom USB driver.
usbd = machine.USBDevice()
usbd.builtin_driver = usbd.BUILTIN_NONE
usbd.config(
    desc_dev=_desc_dev,
    desc_cfg=_desc_cfg,
    desc_strs=_desc_strs,
    open_itf_cb=_open_itf_cb,
    xfer_cb=_xfer_cb,
    control_xfer_cb=_control_xfer_cb,
)
usbd.active(1)

reader = MFRC522(spi_id=0,sck=2,miso=4,mosi=3,cs=1,rst=0)
reader.init()