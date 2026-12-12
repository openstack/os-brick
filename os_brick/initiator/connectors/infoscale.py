# Copyright (c) 2026 Arctera US LLC.
# All Rights Reserved.
#
#    Licensed under the Apache License, Version 2.0 (the "License"); you may
#    not use this file except in compliance with the License. You may obtain
#    a copy of the License at
#
#         http://www.apache.org/licenses/LICENSE-2.0
#
#    Unless required by applicable law or agreed to in writing, software
#    distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
#    WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
#    License for the specific language governing permissions and limitations
#    under the License.

import os
import stat
from typing import Any, Optional

from os_brick.i18n import _
from os_brick.initiator.connectors import remotefs
from os_brick import utils


class InfoScaleConnector(remotefs.RemoteFsConnector):
    """Connector for volumes of the InfoScale Cinder driver.

    Volumes are files on an InfoScale cluster file system. On a cluster node
    that file system is already mounted, so the volume path comes from the
    connection properties. On any other host the Cinder driver sets
    need_export and the connector NFS-mounts the exported share first.

    connection_properties must include:
    name - file name of the volume
    device_path - directory of the volume on the cluster file system, or the
                  path of the volume itself (used when need_export is false)
    export - remote file system to mount (used when need_export is true)

    connection_properties may optionally include:
    need_export - whether to mount export first (default False)
    options - options to pass to mount (used when need_export is true)
    format - volume format; extend_volume supports only raw (default raw)
    """

    def _get_volume_path(self, connection_properties: dict[str, Any]) -> str:
        if connection_properties.get('need_export', False):
            return super()._get_volume_path(connection_properties)

        device_path = connection_properties['device_path']
        name = connection_properties['name']
        # Nova stores the path returned by connect_volume back into
        # device_path, so it may already point at the volume.
        if os.path.basename(device_path) == name:
            return device_path
        return os.path.join(device_path, name)

    @utils.trace
    def extend_volume(self,
                      connection_properties: dict[str, Any]) -> Optional[int]:
        """Return the new size of an extended volume, in bytes.

        Only raw volumes are supported, because only for them is the size of
        the file or block device the size that the guest sees.
        """
        volume_format = connection_properties.get('format') or 'raw'
        if volume_format != 'raw':
            msg = _('Cannot extend an InfoScale volume in %s format.')
            raise NotImplementedError(msg % volume_format)

        volume_path = self._get_volume_path(connection_properties)
        volume_stat = os.stat(volume_path)
        if stat.S_ISREG(volume_stat.st_mode):
            return volume_stat.st_size
        if stat.S_ISBLK(volume_stat.st_mode):
            return utils.get_device_size(self, volume_path)
        msg = _('Cannot extend InfoScale volume %s: it is neither a file nor '
                'a block device.')
        raise NotImplementedError(msg % volume_path)
