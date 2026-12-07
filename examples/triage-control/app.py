from jinja2 import Template


def render(name):
    return Template("Hello {{ name }}").render(name=name)
