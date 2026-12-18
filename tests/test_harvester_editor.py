"""Exercise real editor actions using only synthetic credentials in temp files."""
import os
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

import yaml
from dotenv import dotenv_values
from streamlit.testing.v1 import AppTest

from osint.config import clear_harvester_config_path, save_harvester_config_path
from osint.harvester_config import CONFIG_PATH_ENV, read_config


class EditorTests(unittest.TestCase):
    def setUp(self):
        self.stack=ExitStack(); self.addCleanup(self.stack.close)
        self.root=Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.yaml=self.root/'space folder ñ'/'custom api-key.yml'
        self.yaml.parent.mkdir()
        self.yaml.write_text('note: keep metadata\napikeys:\n  github:\n    key: private-fixture-old\n  tomba:\n    key: keep-fixture-key\n    secret: keep-fixture-secret\n',encoding='utf-8')
        self.env=self.root/'.env'
        self.env.write_text("HUNTER_API_KEY='preserve-fixture'\nOTHER='unchanged'\n",encoding='utf-8')
        self.stack.enter_context(patch.dict(os.environ,{CONFIG_PATH_ENV:str(self.yaml),'HUNTER_SUITE_DIR':str(self.root/'suite')}))
        self.stack.enter_context(patch('osint.harvester_editor.ENV_PATH',self.env))
        self.stack.enter_context(patch('dotenv.load_dotenv',return_value=False))
        self.stack.enter_context(patch('osint.harvester_config._template',return_value={'apikeys':{'github':{'key':None},'tomba':{'key':None,'secret':None}}}))

    def app(self):
        app=AppTest.from_file(str(Path(__file__).resolve().parents[1]/'app.py'),default_timeout=45).run()
        app.sidebar.radio[0].set_value('🔐 Configuración').run()
        self.assertFalse(app.exception)
        return app

    def button(self,app,label):
        return next(button for button in app.button if button.label==label)

    def values(self,app):
        return [item for item in app.text_input if str(item.key).startswith('hv_value_')]

    def load(self,app):
        app.button(key='hv_load').click().run()
        self.assertFalse(app.exception)
        return app

    def test_selected_file_loads_on_entry_without_writing_credentials_or_environment(self):
        before=self.yaml.read_bytes(); env_before=self.env.read_bytes()
        app=self.app()
        self.assertEqual(app.session_state['hv_loaded_config'].path,self.yaml.resolve())
        self.assertTrue(self.values(app))
        self.assertTrue(all(item.value=='' for item in self.values(app)))
        self.assertEqual(self.yaml.read_bytes(),before)
        self.assertEqual(self.env.read_bytes(),env_before)

    def test_automatic_default_load_does_not_require_a_saved_override(self):
        os.environ.pop(CONFIG_PATH_ENV,None)
        with patch('osint.harvester_config.config_candidates',return_value=[self.yaml]):
            app=self.app()
        self.assertEqual(app.session_state['hv_loaded_config'].path,self.yaml.resolve())
        self.assertTrue(self.values(app))
        self.assertNotIn(CONFIG_PATH_ENV,os.environ)
        self.assertNotIn(CONFIG_PATH_ENV,dotenv_values(self.env))

    def test_unrelated_rerun_does_not_reload_or_discard_draft(self):
        # The draft lives in an st.form: a browser keeps unsubmitted form
        # values across an unrelated rerun (verified against Streamlit
        # 1.68 in a real browser), but AppTest discards staged form values
        # on any run() without the form's submit click, so the staged
        # value itself cannot be asserted after app.run() here. What the
        # app controls -- and what this checks -- is that the rerun does
        # not reload the file or drop the loaded editor, and that a draft
        # entered afterwards still saves normally.
        with patch('osint.harvester_editor.read_config',wraps=read_config) as reader:
            app=self.app()
            loaded=app.session_state['hv_loaded_config']
            self.values(app)[0].set_value('unsaved-local-draft')
            self.assertEqual(self.values(app)[0].value,'unsaved-local-draft')
            app.run()
            self.assertFalse(app.exception)
            self.assertEqual(reader.call_count,1)
            self.assertIs(app.session_state['hv_loaded_config'],loaded)
            self.assertTrue(self.values(app))
            self.values(app)[0].set_value('unsaved-local-draft')
            self.button(app,'Guardar cambios y usar archivo').click().run()
            self.assertFalse(app.exception)
        self.assertEqual(yaml.safe_load(self.yaml.read_text())['apikeys']['github']['key'],'unsaved-local-draft')

    def test_returning_to_settings_reloads_the_active_file(self):
        app=self.app(); first=app.session_state['hv_loaded_config'].fingerprint
        app.sidebar.radio[0].set_value('🔎 Análisis').run()
        self.yaml.write_text('apikeys: {github: {key: changed-outside-settings}}')
        app.sidebar.radio[0].set_value('🔐 Configuración').run()
        self.assertFalse(app.exception)
        self.assertNotEqual(app.session_state['hv_loaded_config'].fingerprint,first)
        self.assertTrue(self.values(app))

    def test_reset_to_automatic_discovery_loads_default_in_same_action(self):
        fallback=self.root/'detected.yaml'
        fallback.write_text('apikeys: {github: {key: detected-fixture}}')
        app=self.app()
        with patch('osint.harvester_config.config_candidates',return_value=[fallback]):
            app.button(key='hv_auto').click().run()
        self.assertFalse(app.exception)
        self.assertEqual(app.session_state['hv_loaded_config'].path,fallback.resolve())
        self.assertNotIn(CONFIG_PATH_ENV,os.environ)
        self.assertTrue(self.values(app))

    def test_missing_default_offers_creation_but_does_not_create_on_entry(self):
        self.yaml.unlink()
        app=self.app()
        self.assertFalse(app.session_state['hv_loaded_config'].exists)
        self.assertFalse(self.yaml.exists())
        self.assertTrue(any(button.label=='Crear archivo y usarlo' for button in app.button))

    def test_invalid_default_does_not_retry_read_on_every_rerun(self):
        self.yaml.write_text('apikeys: [hidden-invalid-fixture')
        with patch('osint.harvester_editor.read_config',wraps=read_config) as reader:
            app=self.app()
            self.assertTrue(app.error)
            app.run()
            self.assertEqual(reader.call_count,1)
            self.assertFalse(self.values(app))

    def test_select_load_edit_and_use_preserves_unedited_fields_and_hides_values(self):
        app=self.load(self.app())
        self.assertEqual(len(self.values(app)),1)
        self.assertEqual(self.values(app)[0].value,'')
        self.values(app)[0].set_value('replacement-fixture-token')
        self.button(app,'Guardar cambios y usar archivo').click().run()
        self.assertFalse(app.exception)
        doc=yaml.safe_load(self.yaml.read_text(encoding='utf-8'))
        self.assertEqual(doc['apikeys']['github']['key'],'replacement-fixture-token')
        self.assertEqual(doc['apikeys']['tomba']['secret'],'keep-fixture-secret')
        self.assertEqual(doc['note'],'keep metadata')
        self.assertEqual(dotenv_values(self.env)[CONFIG_PATH_ENV],str(self.yaml.resolve()))
        self.assertEqual(dotenv_values(self.env)['HUNTER_API_KEY'],'preserve-fixture')
        self.assertTrue(all(item.value=='' for item in self.values(app)))
        visible=' '.join(str(item.value) for kind in ['markdown','caption','text','success','error'] for item in app.get(kind))
        self.assertNotIn('private-fixture-old',visible)
        self.assertNotIn('replacement-fixture-token',visible)

    def test_blank_keeps_and_clear_is_explicit(self):
        app=self.load(self.app())
        self.button(app,'Guardar cambios y usar archivo').click().run()
        self.assertEqual(yaml.safe_load(self.yaml.read_text())['apikeys']['github']['key'],'private-fixture-old')
        checkbox=next(item for item in app.checkbox if str(item.key).startswith('hv_clear_'))
        checkbox.check()
        self.button(app,'Guardar cambios y usar archivo').click().run()
        self.assertFalse(app.exception)
        self.assertIsNone(yaml.safe_load(self.yaml.read_text())['apikeys']['github']['key'])

    def test_multi_field_provider_edits_only_selected_field(self):
        app=self.load(self.app())
        app.selectbox(key='hv_editor_provider').set_value('tomba').run()
        self.assertEqual(len(self.values(app)),2)
        self.values(app)[1].set_value('replacement-secret')
        self.button(app,'Guardar cambios y usar archivo').click().run()
        self.assertFalse(app.exception)
        data=yaml.safe_load(self.yaml.read_text())['apikeys']
        self.assertEqual(data['tomba']['key'],'keep-fixture-key')
        self.assertEqual(data['tomba']['secret'],'replacement-secret')
        self.assertEqual(data['github']['key'],'private-fixture-old')

    def test_switching_path_cannot_save_another_files_stale_values(self):
        app=self.load(self.app())
        self.values(app)[0].set_value('unsaved-fixture')
        other=self.root/'other.yaml'; other.write_text('apikeys: {github: {key: other-fixture}}')
        app.text_input(key='hv_editor_path').set_value(str(other)).run()
        self.assertFalse(self.values(app))
        self.assertFalse(any('Guardar cambios y usar archivo'==item.label for item in app.button))
        self.load(app)
        self.assertTrue(all(item.value=='' for item in self.values(app)))
        self.assertEqual(yaml.safe_load(other.read_text())['apikeys']['github']['key'],'other-fixture')

    def test_missing_custom_path_is_created_with_parent_only_on_save(self):
        new=self.root/'new folder'/'nested'/'api-key.yaml'
        app=self.app()
        app.text_input(key='hv_editor_path').set_value(str(new)).run()
        self.load(app)
        self.assertFalse(new.exists())
        self.values(app)[0].set_value('fresh-fixture-token')
        self.button(app,'Crear archivo y usarlo').click().run()
        self.assertFalse(app.exception)
        self.assertEqual(yaml.safe_load(new.read_text())['apikeys']['github']['key'],'fresh-fixture-token')
        self.assertEqual(dotenv_values(self.env)[CONFIG_PATH_ENV],str(new.resolve()))

    def test_external_change_rejected_without_exposing_error_context(self):
        app=self.load(self.app())
        self.values(app)[0].set_value('must-not-overwrite')
        self.yaml.write_text('apikeys: {github: {key: external-fixture-value}}')
        self.button(app,'Guardar cambios y usar archivo').click().run()
        self.assertFalse(app.exception)
        self.assertTrue(any('cambió' in item.value for item in app.error))
        self.assertEqual(yaml.safe_load(self.yaml.read_text())['apikeys']['github']['key'],'external-fixture-value')
        self.assertFalse(any('external-fixture-value' in item.value for item in app.error))

    def test_invalid_yaml_is_not_displayed_and_cannot_be_saved(self):
        self.yaml.write_text('apikeys: [private-invalid-fixture')
        app=self.load(self.app())
        self.assertTrue(app.error)
        self.assertFalse(any('private-invalid-fixture' in item.value for item in app.error))
        self.assertFalse(self.values(app))

    def test_editor_english_labels_and_use_without_edit(self):
        before=self.yaml.read_bytes()
        app=self.app(); app.sidebar.selectbox(key='ui_language').set_value('en').run()
        self.assertIn('theHarvester YAML path',[item.label for item in app.text_input])
        app.button(key='hv_load').click().run()
        app.button(key='hv_use').click().run()
        self.assertFalse(app.exception)
        self.assertEqual(self.yaml.read_bytes(),before)
        self.assertEqual(dotenv_values(self.env)[CONFIG_PATH_ENV],str(self.yaml.resolve()))

    def test_settings_path_preserves_existing_values_and_reset_does_not_remove_yaml(self):
        save_harvester_config_path(self.yaml,env_path=self.env)
        self.assertEqual(dotenv_values(self.env)['OTHER'],'unchanged')
        self.assertEqual(os.environ[CONFIG_PATH_ENV],str(self.yaml.resolve()))
        clear_harvester_config_path(env_path=self.env)
        self.assertNotIn(CONFIG_PATH_ENV,dotenv_values(self.env))
        self.assertNotIn(CONFIG_PATH_ENV,os.environ)
        self.assertTrue(self.yaml.exists())


if __name__=='__main__': unittest.main()
