"""Owned byte endpoints only. No device/configuration discovery or auto-opening."""
import asyncio
import os
import stat


class OwnedStreamEndpoint:
    """Already enrolled Windows pipe/stream; guard authenticates actual peer.

    Native pipe creation must use explicit DACL, local-only/single-instance
    settings and ownership checks, never asyncio's default pipe ACL implicitly.
    """
    def __init__(self, reader, writer, guard, *, enabled=False):
        if not enabled or guard is None or guard() is not True:
            raise PermissionError('Owned serial stream disabled')
        self.reader, self.writer, self.guard = reader, writer, guard
        self.closed = False

    async def read(self, size):
        if self.closed or self.guard() is not True:
            raise PermissionError('Serial stream ownership lost')
        return await self.reader.read(size)

    async def write(self, data):
        if self.closed or self.guard() is not True:
            raise PermissionError('Serial stream ownership lost')
        self.writer.write(data)
        await self.writer.drain()
        return len(data)

    async def close(self):
        self.closed = True
        self.writer.close()
        if hasattr(self.writer, 'wait_closed'):
            await self.writer.wait_closed()
        return True


class PosixSerialEndpoint:
    """Takes ownership of a pre-opened nonblocking raw TTY fd after validation.

    Does not configure termios, alter permissions or open a model-selected path.
    Supervisor enrolls device, raw settings, no-getty ownership and peer policy.
    No threads/uncancellable blocking system calls or terminal escape processing.
    """
    def __init__(self, fd, guard, *, enabled=False):
        if not enabled or os.name != 'posix' or type(fd) is not int or guard is None:
            raise PermissionError('Native serial descriptor disabled')
        import termios
        s = os.fstat(fd)
        if not stat.S_ISCHR(s.st_mode) or not os.isatty(fd) or os.get_blocking(fd) or guard(fd) is not True:
            raise PermissionError('Enrolled nonblocking serial TTY required')
        settings = termios.tcgetattr(fd)
        if settings[0] != 0 or settings[1] != 0 or settings[3] != 0:
            raise PermissionError('Binary-clean raw serial settings required')
        self.fd, self.guard, self.pin, self.closed = fd, guard, (s.st_dev, s.st_ino), False

    async def _io(self, write, value):
        loop = asyncio.get_running_loop()
        while True:
            if self.closed or self.guard(self.fd) is not True:
                raise PermissionError('Serial descriptor ownership lost')
            s = os.fstat(self.fd)
            if (s.st_dev, s.st_ino) != self.pin:
                raise PermissionError('Serial descriptor rebound')
            try:
                return os.write(self.fd, value) if write else os.read(self.fd, value)
            except BlockingIOError:
                future = loop.create_future()
                def ready():
                    if not future.done(): future.set_result(None)
                add = loop.add_writer if write else loop.add_reader
                remove = loop.remove_writer if write else loop.remove_reader
                add(self.fd, ready)
                try:
                    await future
                finally:
                    remove(self.fd)

    async def read(self, size):
        return await self._io(False, size)

    async def write(self, data):
        return await self._io(True, data)

    async def drain(self):
        """Observe TX queue empty before restoring UART settings, no blocking tcdrain.

        Caller must retain its communication timeout around this operation.
        """
        import array
        import fcntl
        import termios
        while True:
            if self.closed or self.guard(self.fd) is not True:raise PermissionError('Serial ownership lost before drain')
            s=os.fstat(self.fd)
            if (s.st_dev,s.st_ino)!=self.pin:raise PermissionError('Serial descriptor rebound before drain')
            pending=array.array('i',[0]);fcntl.ioctl(self.fd,termios.TIOCOUTQ,pending,True)
            if pending[0]==0:return True
            if pending[0]<0:raise PermissionError('Unknown UART output queue')
            await asyncio.sleep(.002)

    async def close(self):
        if not self.closed:
            self.closed = True
            try:
                s=os.fstat(self.fd)
                if (s.st_dev,s.st_ino)!=self.pin:
                    return False  # Never close an unrelated rebound descriptor.
            except OSError:
                return False
            os.close(self.fd)
            self.close_confirmed=True
        return getattr(self,'close_confirmed',False)
