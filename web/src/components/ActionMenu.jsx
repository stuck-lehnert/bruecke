import React from 'react'
import { Button as HeroButton, Dropdown, Label } from '@heroui/react'

export function ActionMenu({ label = 'Actions', items, trigger, primary, popoverClassName }) {
  return (
    <Dropdown>
      <HeroButton
        aria-label={label}
        variant={primary ? 'primary' : 'secondary'}
        size="sm"
        isIconOnly={!trigger}
      >
        {trigger || '•••'}
      </HeroButton>
      <Dropdown.Popover placement="bottom end" className={popoverClassName}>
        <Dropdown.Menu
          aria-label={label}
          disabledKeys={items.flatMap((item, index) => (item.disabled ? [String(index)] : []))}
          onAction={(key) => items[Number(key)]?.onAction()}
        >
          {items.map((item, index) => (
            <Dropdown.Item
              key={index}
              id={String(index)}
              textValue={item.label}
              variant={item.danger ? 'danger' : 'default'}
            >
              <Label>{item.label}</Label>
            </Dropdown.Item>
          ))}
        </Dropdown.Menu>
      </Dropdown.Popover>
    </Dropdown>
  )
}
