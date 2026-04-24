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

import copy
import json
import os
import stat
from unittest import mock

from os_brick import exception
from os_brick.initiator import connector
from os_brick.initiator.connectors import infoscale
from os_brick.remotefs import remotefs as remotefs_client
from os_brick.tests.initiator import test_connector
from os_brick import utils


class InfoScaleConnectorTestCase(test_connector.ConnectorTestCase):
    """Test cases for the InfoScale connector."""

    TEST_BASE = '/mnt/test'
    TEST_EXPORT = '192.0.2.10:/infoscale/fs1'
    TEST_CLUSTER_PATH = '/infoscale/fs1'
    TEST_NAME = 'volume-9c592d52-ce47-4263-8c21-4ecf3c029cdb'
    TEST_BLOCK_DG_PATH = '/dev/vx/dsk/dg1'
    TEST_BLOCK_PATH = TEST_BLOCK_DG_PATH + '/' + TEST_NAME

    def setUp(self):
        super(InfoScaleConnectorTestCase, self).setUp()
        self.connector = self._connector()
        self.client = self.connector._remotefsclient
        self.mock_mount = self.mock_object(self.client, 'mount',
                                           autospec=True)
        self.mount_point = self.client.get_mount_point(self.TEST_EXPORT)
        self.export_path = self.mount_point + '/' + self.TEST_NAME
        self.cluster_path = self.TEST_CLUSTER_PATH + '/' + self.TEST_NAME

    def _connector(self):
        return infoscale.InfoScaleConnector(
            'infoscale', root_helper='sudo', execute=self.fake_execute,
            infoscale_mount_point_base=self.TEST_BASE)

    def _properties(self, **kwargs):
        """Return new connection properties of a volume on a cluster node."""
        properties = {'need_export': False,
                      'export': '',
                      'name': self.TEST_NAME,
                      'device_path': self.TEST_CLUSTER_PATH,
                      'format': 'raw',
                      'infoscale_voltype': 'file',
                      'infoscale_protoname': 'infoscale'}
        properties.update(kwargs)
        return properties

    def _export_properties(self, **kwargs):
        """Return new connection properties of an NFS-exported volume."""
        kwargs.setdefault('need_export', True)
        kwargs.setdefault('export', self.TEST_EXPORT)
        return self._properties(**kwargs)

    def _mock_stat(self, mode, size=0):
        return self.mock_object(os, 'stat',
                                return_value=mock.Mock(st_mode=mode,
                                                       st_size=size))

    def test_init_mount_point_base(self):
        self.assertIsInstance(self.client,
                              remotefs_client.InfoScaleRemoteFsClient)
        self.assertEqual(self.TEST_BASE, self.client.get_mount_base())

    def test_init_mount_point_base_from_conn(self):
        infoscale_connector = infoscale.InfoScaleConnector(
            'infoscale', root_helper='sudo',
            conn={'mount_point_base': '/mnt/conn'})
        self.assertEqual('/mnt/conn', infoscale_connector.get_search_path())

    def test_init_explicit_mount_point_base_wins(self):
        infoscale_connector = infoscale.InfoScaleConnector(
            'infoscale', root_helper='sudo',
            infoscale_mount_point_base=self.TEST_BASE,
            conn={'mount_point_base': '/mnt/conn'})
        self.assertEqual(self.TEST_BASE,
                         infoscale_connector.get_search_path())

    def test_init_no_mount_point_base(self):
        self.assertRaises(exception.InvalidParameterValue,
                          infoscale.InfoScaleConnector,
                          'infoscale', root_helper='sudo')

    def test_init_forwards_execute(self):
        self.client._execute('true')
        self.assertEqual(['true'], self.cmds)

    def test_set_execute_updates_client(self):
        new_execute = mock.Mock(return_value=('', ''))
        self.connector.set_execute(new_execute)
        self.client._execute('true')
        new_execute.assert_called_once_with('true')
        self.assertEqual([], self.cmds)

    def test_factory_builds_infoscale_connector(self):
        obj = connector.InitiatorConnector.factory(
            'infoscale', None, infoscale_mount_point_base=self.TEST_BASE,
            arch='x86_64')
        self.assertIsInstance(obj, infoscale.InfoScaleConnector)
        self.assertIsInstance(obj._remotefsclient,
                              remotefs_client.InfoScaleRemoteFsClient)
        self.assertEqual('nfs', obj._remotefsclient._mount_type)

    def test_get_search_path(self):
        self.assertEqual(self.TEST_BASE, self.connector.get_search_path())

    def test_connect_volume_cluster_path(self):
        result = self.connector.connect_volume(self._properties())
        self.assertEqual({'path': self.cluster_path}, result)
        self.mock_mount.assert_not_called()

    def test_connect_volume_cluster_path_already_resolved(self):
        properties = self._properties(device_path=self.cluster_path)
        result = self.connector.connect_volume(properties)
        self.assertEqual({'path': self.cluster_path}, result)

    def test_connect_volume_cluster_path_name_suffix(self):
        # Only a whole path component may match the volume name.
        device_path = '/vols/my' + self.TEST_NAME
        properties = self._properties(device_path=device_path)
        result = self.connector.connect_volume(properties)
        self.assertEqual({'path': device_path + '/' + self.TEST_NAME},
                         result)

    def test_connect_volume_block_device(self):
        properties = self._properties(device_path=self.TEST_BLOCK_PATH,
                                      infoscale_voltype='block')
        result = self.connector.connect_volume(properties)
        self.assertEqual({'path': self.TEST_BLOCK_PATH}, result)

    def test_connect_volume_block_device_dg_directory(self):
        # device_path is the disk group directory and name the volume;
        # after Nova writes the returned path back it is used unchanged.
        properties = self._properties(device_path=self.TEST_BLOCK_DG_PATH,
                                      infoscale_voltype='block')
        self.assertEqual([self.TEST_BLOCK_PATH],
                         self.connector.get_volume_paths(properties))
        first = self.connector.connect_volume(properties)
        self.assertEqual({'path': self.TEST_BLOCK_PATH}, first)
        properties['device_path'] = first['path']
        self.assertEqual(first, self.connector.connect_volume(properties))
        self.mock_mount.assert_not_called()

    def test_connect_volume_need_export_missing(self):
        properties = self._properties()
        del properties['need_export']
        result = self.connector.connect_volume(properties)
        self.assertEqual({'path': self.cluster_path}, result)
        self.mock_mount.assert_not_called()

    def test_connect_volume_export(self):
        result = self.connector.connect_volume(self._export_properties())
        self.assertEqual({'path': self.export_path}, result)
        self.mock_mount.assert_called_once_with(self.TEST_EXPORT, [])

    def test_connect_volume_export_with_options(self):
        properties = self._export_properties(options='-o nolock')
        self.connector.connect_volume(properties)
        self.mock_mount.assert_called_once_with(self.TEST_EXPORT,
                                                ['-o', 'nolock'])

    def test_connect_volume_export_ignores_written_back_device_path(self):
        # device_path already names the volume file, but on a host outside
        # the cluster the path must come from the mounted export.
        properties = self._export_properties(device_path=self.cluster_path)
        result = self.connector.connect_volume(properties)
        self.assertEqual({'path': self.export_path}, result)
        self.mock_mount.assert_called_once_with(self.TEST_EXPORT, [])

    def test_connect_volume_export_reconnect_after_host_reboot(self):
        # Nova writes the returned path back into device_path, saves the
        # connection info and passes it to connect_volume again when the
        # instance is started after the compute host rebooted.
        properties = self._export_properties()
        expected = copy.deepcopy(properties)
        first = self.connector.connect_volume(properties)
        self.assertEqual(expected, properties)
        properties['device_path'] = first['path']
        saved = json.loads(json.dumps(properties))
        second = self.connector.connect_volume(saved)

        self.assertEqual({'path': self.export_path}, first)
        self.assertEqual(first, second)
        self.assertEqual([mock.call(self.TEST_EXPORT, []),
                          mock.call(self.TEST_EXPORT, [])],
                         self.mock_mount.call_args_list)
        self.assertEqual(properties, saved)

    def test_connect_volume_export_remounts_after_host_reboot(self):
        # Uses the real client, so mount() checks /proc/mounts and runs the
        # mount commands through fake_execute.
        infoscale_connector = self._connector()
        client = infoscale_connector._remotefsclient
        mount_point = client.get_mount_point(self.TEST_EXPORT)
        # /proc/mounts: not mounted yet, mounted, then empty again after
        # the compute host rebooted.
        self.mock_object(client, '_read_mounts',
                         side_effect=[{}, {mount_point: self.TEST_EXPORT},
                                      {}])
        mount_cmds = ['mkdir -p %s' % mount_point,
                      'mount -t nfs -o vers=4,minorversion=2 %s %s' % (
                          self.TEST_EXPORT, mount_point)]
        properties = self._export_properties()

        path = infoscale_connector.connect_volume(properties)['path']
        self.assertEqual(mount_cmds, self.cmds)
        properties['device_path'] = path

        self.cmds = []
        infoscale_connector.connect_volume(properties)
        self.assertEqual([], self.cmds)

        result = infoscale_connector.connect_volume(properties)
        self.assertEqual(mount_cmds, self.cmds)
        self.assertEqual({'path': path}, result)

    def test_connect_volume_does_not_modify_properties(self):
        for properties in (self._properties(), self._export_properties()):
            expected = copy.deepcopy(properties)
            self.connector.connect_volume(properties)
            self.assertEqual(expected, properties)

    def test_connect_volume_missing_name(self):
        for properties in (self._properties(), self._export_properties()):
            del properties['name']
            self.assertRaises(KeyError, self.connector.connect_volume,
                              properties)

    def test_connect_volume_missing_device_path(self):
        properties = self._properties()
        del properties['device_path']
        self.assertRaises(KeyError, self.connector.connect_volume,
                          properties)

    def test_connect_volume_empty_properties(self):
        self.assertRaises(KeyError, self.connector.connect_volume, {})

    def test_connect_volume_mount_failure(self):
        self.mock_mount.side_effect = exception.BrickException()
        self.assertRaises(exception.BrickException,
                          self.connector.connect_volume,
                          self._export_properties())

    def test_get_volume_paths(self):
        self.assertEqual([self.cluster_path],
                         self.connector.get_volume_paths(self._properties()))
        self.assertEqual(
            [self.export_path],
            self.connector.get_volume_paths(self._export_properties()))

    def test_disconnect_volume(self):
        self.assertIsNone(self.connector.disconnect_volume(
            self._export_properties(), {}))
        self.mock_mount.assert_not_called()
        self.assertEqual([], self.cmds)

    def test_extend_volume_file(self):
        mock_stat = self._mock_stat(stat.S_IFREG | 0o644, size=2048)
        size = self.connector.extend_volume(self._properties())
        self.assertEqual(2048, size)
        mock_stat.assert_called_once_with(self.cluster_path)

    def test_extend_volume_format_none(self):
        self._mock_stat(stat.S_IFREG | 0o644, size=2048)
        size = self.connector.extend_volume(self._properties(format=None))
        self.assertEqual(2048, size)

    def test_extend_volume_block_device(self):
        self._mock_stat(stat.S_IFBLK | 0o660)
        mock_size = self.mock_object(utils, 'get_device_size',
                                     return_value=4096)
        properties = self._properties(device_path=self.TEST_BLOCK_PATH,
                                      infoscale_voltype='block')
        self.assertEqual(4096, self.connector.extend_volume(properties))
        mock_size.assert_called_once_with(self.connector,
                                          self.TEST_BLOCK_PATH)

    def test_extend_volume_block_device_dg_directory(self):
        mock_stat = self._mock_stat(stat.S_IFBLK | 0o660)
        mock_size = self.mock_object(utils, 'get_device_size',
                                     return_value=4096)
        properties = self._properties(device_path=self.TEST_BLOCK_DG_PATH,
                                      infoscale_voltype='block')
        self.assertEqual(4096, self.connector.extend_volume(properties))
        mock_stat.assert_called_once_with(self.TEST_BLOCK_PATH)
        mock_size.assert_called_once_with(self.connector,
                                          self.TEST_BLOCK_PATH)

    def test_extend_volume_block_device_size_unknown(self):
        self._mock_stat(stat.S_IFBLK | 0o660)
        self.mock_object(utils, 'get_device_size', return_value=None)
        properties = self._properties(device_path=self.TEST_BLOCK_PATH,
                                      infoscale_voltype='block')
        self.assertIsNone(self.connector.extend_volume(properties))

    def test_extend_volume_not_raw(self):
        mock_stat = self.mock_object(os, 'stat')
        properties = self._export_properties(format='qcow2')
        self.assertRaises(NotImplementedError, self.connector.extend_volume,
                          properties)
        mock_stat.assert_not_called()
        self.mock_mount.assert_not_called()

    def test_extend_volume_not_file_or_block(self):
        self._mock_stat(stat.S_IFDIR | 0o755)
        self.assertRaises(NotImplementedError, self.connector.extend_volume,
                          self._properties())

    def test_extend_volume_missing_volume(self):
        self.mock_object(os, 'stat', side_effect=FileNotFoundError())
        self.assertRaises(FileNotFoundError, self.connector.extend_volume,
                          self._properties())

    def test_extend_volume_export(self):
        mock_stat = self._mock_stat(stat.S_IFREG | 0o644, size=1024)
        size = self.connector.extend_volume(self._export_properties())
        self.assertEqual(1024, size)
        self.mock_mount.assert_called_once_with(self.TEST_EXPORT, [])
        mock_stat.assert_called_once_with(self.export_path)
