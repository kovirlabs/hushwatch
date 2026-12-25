"""One SSH login with a password. Runs in the image of OpenCanary, which has the
library for it. Only for the practice network."""
import sys

from twisted.conch.ssh import connection, keys, transport, userauth
from twisted.internet import defer, protocol, reactor


class Login(userauth.SSHUserAuthClient):
    def getPassword(self, prompt=None):
        return defer.succeed(sys.argv[3].encode())

    def getPublicKey(self):
        return None


class Client(transport.SSHClientTransport):
    begun = False

    def sendKexInit(self):
        # Not together with the version, as OpenSSH does it. OpenCanary drops a
        # client that sends both at once and has "libssh" in the name of a method.
        if self.gotVersion and not self.begun:
            self.begun = True
            super().sendKexInit()

    def dataReceived(self, data):
        super().dataReceived(data)
        self.sendKexInit()

    def verifyHostKey(self, key, fingerprint):
        keys.Key.fromString(key)
        return defer.succeed(True)

    def connectionSecure(self):
        self.requestService(Login(sys.argv[2].encode(), connection.SSHConnection()))

    def connectionLost(self, reason=None):
        if reactor.running:
            reactor.stop()


f = protocol.ClientFactory()
f.protocol = Client
f.clientConnectionFailed = lambda *_: reactor.stop()
reactor.connectTCP(sys.argv[1], 22, f)
reactor.callLater(15, reactor.stop)
reactor.run()
