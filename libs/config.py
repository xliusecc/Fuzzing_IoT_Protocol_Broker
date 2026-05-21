import os
import json

class ConfigManager:
    _instance = None  # 单例实例

    def __new__(cls):
        # 如果实例不存在，则创建实例
        if cls._instance is None:
            cls._instance = super(ConfigManager, cls).__new__(cls)
            cls._instance.load_config()
        return cls._instance

    def load_config(self):
        """加载配置文件"""
        current_dir = os.path.dirname(os.path.abspath(__file__))
        config_path = os.path.join(current_dir, '..', 'config.json')
        with open(config_path, 'r') as f:
            self.config = json.load(f)

    def get_config(self):
        """获取配置"""
        return self.config
